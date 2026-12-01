<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Link;

/**
 * Данные для веб-интерфейса: проверенная топология и кадры дампа с описаниями и временем пролёта.
 * Кадры выдаются потоком по одному (дампы тяжёлого трафика — сотни тысяч кадров),
 * байты кадра браузер запрашивает отдельно по смещению в дампе.
 */
final class Replay
{
    private function __construct(
        private readonly Network $network,
        private readonly PcapngReader $dump,
        private readonly string $networkPath,
        private readonly string $dumpPath,
    ) {
    }

    /** Загружает сеть и проверяет, что дамп записан для неё (читает только заголовки дампа). */
    public static function open(string $networkPath, string $dumpPath): self
    {
        $network = NetworkLoader::fromFile($networkPath, new Simulation(0));
        $dump = new PcapngReader($dumpPath);
        $interfaces = array_column($dump->interfaces(), 'name');
        $names = array_map(static fn(Link $link) => $link->name(), $network->links);
        if ($interfaces !== $names) {
            $mismatch = array_key_first(array_diff_assoc($interfaces, $names) + array_diff_assoc($names, $interfaces));
            throw new \RuntimeException(sprintf(
                '%s не соответствует %s (дамп другой сети или прежней версии эмулятора): в дампе каналов %d, в описании — %d;'
                . ' канал №%d: «%s» вместо «%s». Запустите bin/netemu run %s заново.',
                basename($dumpPath),
                basename($networkPath),
                count($interfaces),
                count($names),
                $mismatch + 1,
                $interfaces[$mismatch] ?? 'нет',
                $names[$mismatch] ?? 'нет',
                basename($networkPath),
            ));
        }

        return new self($network, $dump, $networkPath, $dumpPath);
    }

    /**
     * Записи по порядку: заголовок (сеть), кадры, затем {"end": число кадров} или {"error": причина}.
     *
     * @param \Closure(array<string, mixed>): void $emit
     */
    public function stream(\Closure $emit): void
    {
        $emit($this->header());
        $describer = new FrameDescriber();
        $count = 0;
        try {
            foreach ($this->dump->packets() as $packet) {
                $emit($this->frame($describer, $packet, ++$count));
            }
        } catch (\RuntimeException $e) {
            $emit(['error' => $e->getMessage()]);

            return;
        }
        $emit(['end' => $count]);
    }

    /** @return array<string, mixed> */
    private function header(): array
    {
        return [
            'files' => ['network' => basename($this->networkPath), 'dump' => basename($this->dumpPath)],
            'version' => $this->dump->version(),
            'about' => $this->network->about,
            'media' => Link::BANDWIDTH,
            'nodes' => array_values(array_map(static fn($node) => [
                'name' => $node->name,
                'type' => $node->type,
                'ports' => array_map(static fn($port) => [
                    'name' => $port->name,
                    'address' => $port->cidr(),
                    'address6' => array_map(static fn(array $a) => "{$a['address']}/{$a['prefix']}", $port->ip6),
                    // по идентификатору интерфейса из link-local узнаются и адреса SLAAC, появляющиеся только при работе
                    'linkLocal' => $port->linkLocal,
                    'peer' => $port->link->other($port)->node->name . ':' . $port->link->other($port)->name,
                ], $node->ports),
                'dns' => $node instanceof IpNode ? $node->dnsServer : null,
                'services' => $node instanceof IpNode ? $node->services : [],
                'routes' => $node instanceof IpNode ? self::routes($node) : [],
                'protocols' => $node instanceof IpNode ? $node->features() : [],
            ], $this->network->nodes)),
            'links' => array_map(static fn(Link $link) => [
                'name' => $link->name(),
                'a' => $link->a->node->name,
                'b' => $link->b->node->name,
                'medium' => $link->medium,
                'bandwidth' => $link->bandwidth,
                'description' => $link->describe(),
            ], $this->network->links),
            'events' => array_map(fn(array $event) => [
                'at' => $event['at'],
                'type' => $event['type'],
                'link' => $event['link'] === null ? null : array_search($event['link'], $this->network->links, true),
                'node' => $event['node']?->name,
                'text' => Network::describeEvent($event),
            ], $this->network->events),
            'until' => $this->network->until,
        ];
    }

    /** @return list<array{destination: string, gateway: ?string, port: ?string, source: string}> маршруты IPv4 и IPv6, по хопу на строку */
    private static function routes(IpNode $node): array
    {
        $rows = [];
        foreach ($node->routes() as $route) {
            foreach ($route['hops'] ?: [['gateway' => null, 'port' => null]] as $hop) {
                $rows[] = [
                    'destination' => long2ip($route['network']) . "/{$route['prefix']}",
                    'gateway' => $hop['gateway'],
                    'port' => $hop['port']?->name,
                    'source' => $route['source'],
                ];
            }
        }
        foreach ($node->v6->routes() as $route) {
            $rows[] = [
                'destination' => inet_ntop($route['network']) . "/{$route['prefix']}",
                'gateway' => $route['gateway'],
                'port' => $route['port']->name,
                'source' => $route['gateway'] === null ? 'connected' : 'static',
            ];
        }

        return $rows;
    }

    /**
     * @param array{interface: int, time: float, data: string, comment: ?string, offset: int} $packet
     * @return array<string, mixed>
     */
    private function frame(FrameDescriber $describer, array $packet, int $number): array
    {
        $link = $this->network->links[$packet['interface']];
        $endpoints = [$link->a->node->name, $link->b->node->name];
        $comment = PcapngWriter::parseComment($packet['comment'] ?? '');
        if ($comment === null || !in_array([$comment['from'], $comment['to']], [$endpoints, array_reverse($endpoints)], true)) {
            throw new \RuntimeException("кадр №$number: нет комментария с направлением по каналу {$link->name()} — дамп записан не эмулятором");
        }
        $bit = $comment['bit'];
        $data = $packet['data'];
        if ($bit !== null && $bit >= strlen($data) * 8) {
            throw new \RuntimeException("кадр №$number: номер искажённого бита вне кадра");
        }
        try {
            $info = $describer->describe($bit === null ? $data : Link::flipBit($data, $bit), $link->linktype());
        } catch (\UnexpectedValueException $e) {
            $info = ['protocol' => '?', 'text' => "нераспознанный кадр: {$e->getMessage()}", 'flow' => null];
        }

        // в дампах прежних версий нет времени в пути — оно считается по параметрам канала
        $direction = $comment['from'] === $link->a->node->name ? 0 : 1;
        $inFlight = $comment['inFlight'] ?? ($comment['dropped'] !== null ? 0.0 : $link->delay + $link->serializationTime(strlen($data), $direction));

        return [
            'arrival' => $packet['time'],
            'departure' => round($packet['time'] - $inFlight, 9),
            'link' => $packet['interface'],
            'from' => $comment['from'],
            'to' => $comment['to'],
            'protocol' => $info['protocol'],
            'text' => $info['text'],
            'flow' => $info['flow'],
            'direction' => $info['direction'] ?? null,
            'tcp' => $info['tcp'] ?? null,
            'corruptedBit' => $bit,
            'collision' => $comment['collision'],
            'dropped' => $comment['dropped'],
            'queued' => $comment['queued'],
            'ahead' => $comment['ahead'],
            'offset' => $packet['offset'],
            'length' => strlen($data),
        ];
    }
}
