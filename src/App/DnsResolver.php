<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\LogThrottle;
use Oleg\NetworkEmulator\Proto\Dns;

/**
 * Рекурсивный резолвер на UDP/53: на запрос клиента сам проходит иерархию — от корневых серверов
 * по отсылкам (NS и glue) до авторитетного сервера зоны — и кэширует всё узнанное на время TTL:
 * адреса, отрицательные ответы и делегирования. Повторный запрос того же имени отвечается
 * из кэша, а запрос соседнего имени начинается сразу с сервера нужной зоны.
 *
 * Защита кэша от подложных ответов (RFC 5452): каждый запрос уходит со случайного порта
 * и со случайным идентификатором; ответ принимается, только если пришёл с адреса спрошенного
 * сервера с порта 53 и отвечает на тот же вопрос. Отсылка принимается, только если ведёт
 * в зону внутри полномочий ответившего сервера и к зоне, в которой лежит искомое имя
 * (проверка bailiwick), а адрес — только для заданного имени.
 */
final class DnsResolver
{
    private const TIMEOUT = 2.0;
    private const MAX_STEPS = 10;
    private const NEGATIVE_TTL = 60;

    /** @var array<string, array{address: ?string, rcode: int, expires: float}> «имя|тип» → ответ */
    private array $answers = [];
    /** @var array<string, array{servers: list<string>, expires: float}> зона → адреса её серверов */
    private array $zones = [];

    /** @param list<string> $rootHints адреса корневых серверов */
    public static function install(IpNode $node, array $rootHints): void
    {
        $resolver = new self($node, $rootHints);
        $node->udpBind(53, $resolver->receive(...));
    }

    private readonly LogThrottle $journal;

    /** @param list<string> $rootHints */
    private function __construct(private readonly IpNode $node, private readonly array $rootHints)
    {
        $this->journal = new LogThrottle($node);
    }

    private function receive(string $client, int $clientPort, string $payload): void
    {
        $query = Dns::decode($payload);
        if ($query->response) {
            return;
        }
        $name = strtolower(rtrim($query->name, '.'));
        $key = "$name|{$query->type}";
        $cached = $this->answers[$key] ?? null;
        if ($cached !== null && $cached['expires'] > $this->now()) {
            $this->node->log("резолвер: {$name} {$query->typeName()} — из кэша, осталось " . (int) ($cached['expires'] - $this->now()) . ' с');
            $this->reply($client, $clientPort, $query, $cached['address'], $cached['rcode'], (int) ($cached['expires'] - $this->now()));

            return;
        }
        [$servers, $zone, $label] = $this->closestServers($name);
        $this->iterate($name, $query, $client, $clientPort, $servers, $zone, [$label], 0);
    }

    /**
     * Шаг итеративного поиска: вопрос серверу зоны; отсылка — к серверам вложенной зоны.
     *
     * @param list<string> $servers
     * @param string $zone зона, за которую отвечают эти серверы ('' — корень)
     * @param list<string> $path зоны, чьи серверы уже спрошены или спрашиваются, — для журнала
     */
    private function iterate(string $name, Dns $query, string $client, int $clientPort, array $servers, string $zone, array $path, int $step): void
    {
        if ($servers === [] || $step >= self::MAX_STEPS) {
            $this->reply($client, $clientPort, $query, null, 2, 0); // SERVFAIL

            return;
        }
        $server = $servers[0];
        $port = $this->node->randomUdpPort();
        $id = $this->node->sim->rng->getInt(0, 0xFFFF);
        $done = false;
        $this->node->udpBind($port, function (string $src, int $srcPort, string $payload) use (&$done, $port, $id, $server, $name, $query, $client, $clientPort, $servers, $zone, $path, $step): void {
            $response = Dns::decode($payload);
            if ($done || !$response->response) {
                return;
            }
            if ($src !== $server || $srcPort !== 53 || $response->id !== $id || strcasecmp(rtrim($response->name, '.'), $name) !== 0 || $response->type !== $query->type) {
                $this->journal->log('forged', static fn() => sprintf(
                    'резолвер: ответ о %s от %s:%d отброшен — %s',
                    $response->name,
                    $src,
                    $srcPort,
                    $src !== $server || $srcPort !== 53 ? "спрашивали $server:53" : ($response->id !== $id ? 'не тот идентификатор запроса' : 'ответ на другой вопрос'),
                ));

                return;
            }
            $done = true;
            $this->node->udpClose($port);
            $this->handle($response, $name, $query, $client, $clientPort, $zone, $path, $step);
        });
        $this->node->udpSend($port, $server, 53, (new Dns($id, false, $name, $query->type, recursionDesired: false))->encode());
        $this->node->sim->after(self::TIMEOUT, function () use (&$done, $port, $name, $query, $client, $clientPort, $servers, $zone, $path, $step): void {
            if ($done) {
                return;
            }
            $done = true;
            $this->node->udpClose($port);
            // сервер молчит — следующий сервер той же зоны
            $this->iterate($name, $query, $client, $clientPort, array_slice($servers, 1), $zone, $path, $step + 1);
        });
    }

    /** @param list<string> $path */
    private function handle(Dns $response, string $name, Dns $query, string $client, int $clientPort, string $asked, array $path, int $step): void
    {
        $now = $this->now();
        $key = "$name|{$query->type}";
        $address = $response->addressFor($name);
        if ($address !== null || $response->rcode === Dns::NXDOMAIN || ($response->authoritative && $response->authority === [])) {
            $ttl = $address !== null ? $response->ttl() : self::NEGATIVE_TTL;
            $this->answers[$key] = ['address' => $address, 'rcode' => $response->rcode, 'expires' => $now + $ttl];
            $this->node->log(sprintf(
                'резолвер: %s %s → %s за %d %s (%s)',
                $name,
                $query->typeName(),
                $address ?? ($response->rcode === Dns::NXDOMAIN ? 'NXDOMAIN' : 'нет записи'),
                $step + 1,
                $step === 0 ? 'запрос' : ($step < 4 ? 'запроса' : 'запросов'),
                implode(' → ', $path),
            ));
            $this->reply($client, $clientPort, $query, $address, $response->rcode, $ttl);

            return;
        }
        // отсылка: запоминаем серверы вложенной зоны и спрашиваем их
        $zone = null;
        $servers = [];
        foreach ($response->authority as $record) {
            if ($record['type'] !== Dns::TYPE_NS) {
                continue;
            }
            $zone = $record['name'];
            foreach ($response->additional as $glue) {
                if (strcasecmp($glue['name'], $record['data']) === 0 && $glue['type'] === Dns::TYPE_A) {
                    $servers[] = $glue['data'];
                }
            }
        }
        if ($zone === null || $servers === []) {
            $this->reply($client, $clientPort, $query, null, 2, 0);

            return;
        }
        $zone = strtolower(rtrim($zone, '.'));
        if (!self::below($zone, $asked) || !($name === $zone || str_ends_with($name, ".$zone"))) {
            // сервер зоны может отослать только в свою вложенную зону, и только к той, где лежит имя
            $this->node->log(sprintf('резолвер: отсылка к зоне %s от сервера зоны %s отброшена — вне её полномочий', $zone, $asked === '' ? 'корень' : $asked));
            $this->reply($client, $clientPort, $query, null, 2, 0);

            return;
        }
        $this->zones[$zone] = ['servers' => $servers, 'expires' => $now + ($response->authority[0]['ttl'] ?? 0)];
        $this->iterate($name, $query, $client, $clientPort, $servers, $zone, [...$path, $zone], $step + 1);
    }

    /** Зона $child лежит строго внутри зоны $parent ('' — корень). */
    private static function below(string $child, string $parent): bool
    {
        return $child !== $parent && ($parent === '' || str_ends_with($child, ".$parent"));
    }

    /** @return array{0: list<string>, 1: string, 2: string} серверы самой близкой известной зоны над именем (или корня), её имя и подпись для журнала */
    private function closestServers(string $name): array
    {
        $best = null;
        foreach ($this->zones as $zone => $entry) {
            if ($entry['expires'] > $this->now() && ($name === $zone || str_ends_with($name, ".$zone")) && ($best === null || strlen($zone) > strlen($best))) {
                $best = $zone;
            }
        }

        return $best === null ? [$this->rootHints, '', 'корень'] : [$this->zones[$best]['servers'], $best, "$best, из кэша"];
    }

    private function reply(string $client, int $port, Dns $query, ?string $address, int $rcode, int $ttl): void
    {
        $answers = $address === null ? [] : [['name' => $query->name, 'type' => $query->type, 'ttl' => max(0, $ttl), 'data' => $address]];
        $answer = new Dns($query->id, true, $query->name, $query->type, $rcode, $answers, recursionDesired: $query->recursionDesired, recursionAvailable: true);
        $this->node->udpSend(53, $client, $port, $answer->encode());
    }

    private function now(): float
    {
        return $this->node->sim->now();
    }
}
