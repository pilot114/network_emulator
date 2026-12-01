<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Routing;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Net\TcpConnection;
use Oleg\NetworkEmulator\Proto\Bgp as Message;
use Oleg\NetworkEmulator\Proto\Ip;

/**
 * BGP-4 (RFC 4271): маршрутизация между автономными системами по атрибутам пути.
 *
 * Сессии: eBGP — с непосредственно соединёнными маршрутизаторами других AS, iBGP — полносвязно
 * со всеми BGP-маршрутизаторами своей AS по адресам Router ID (путь до них даёт OSPF).
 * Соединение TCP 179 открывает сторона с меньшим Router ID. OPEN → KEEPALIVE → Established,
 * затем обмен UPDATE; keepalive каждые 10 с, hold 30 с. Пропажа несущей сразу рвёт eBGP-сессию
 * через этот канал (fast external fallover).
 *
 * Своя AS объявляет подключённые сети LAN и префиксы из announce; объявленный, но не свой
 * префикс маршрутизируется в Null0 — так выглядит перехват префикса (hijack). Выбор пути:
 * свой префикс, больший LOCAL_PREF, короче AS_PATH, eBGP раньше iBGP, меньший Router ID соседа.
 * Пути со своей AS в AS_PATH отбрасываются (защита от петель). В iBGP пути передаются с NEXT_HOP
 * себя (next-hop-self) и не передаются дальше другим iBGP-соседям.
 *
 * Защита от перехвата при приёме маршрутов: фильтр префиксов eBGP-соседа (принимаются только
 * префиксы внутри разрешённых ему) и проверка происхождения по RPKI (ROV, RFC 6811). ROA говорит,
 * какая AS вправе объявлять префикс и до какой длины; маршрут, накрытый ROA, но с другой исходной AS
 * или длиннее maxLength, недействителен (Invalid) и отбрасывается. Маршрут без ROA (NotFound) принимается.
 *
 * @phpstan-import-type Path from Message
 */
final class Bgp extends RoutingProtocol
{
    private const HOLD = 30;
    private const KEEPALIVE = 10.0;
    private const CONNECT_RETRY = 2.0;
    private const LOCAL_PREF = 100;

    /**
     * @var array<string, array{address: string, local: string, asn: int, ebgp: bool, port: ?Port, active: bool, state: string, connection: ?TcpConnection, buffer: string, heard: int, routerId: ?string}>
     *      адрес соседа → сессия
     */
    private array $sessions = [];
    /** @var array<string, array{0: int, 1: int}> «сеть/префикс» → свои объявляемые сети */
    private array $originated = [];
    /** @var array<string, array<string, Path>> сосед → сеть → путь (Adj-RIB-In) */
    private array $ribIn = [];
    /** @var array<string, array{path: Path, peer: ?string}> сеть → лучший путь (peer null — свой префикс) */
    private array $best = [];
    /** @var array<string, array<string, string>> сосед → сеть → отправленные атрибуты (Adj-RIB-Out) */
    private array $ribOut = [];
    private int $heard = 0;
    /** @var array<int, list<array{0: int, 1: int}>> порт eBGP-соседа (spl_object_id) → разрешённые ему префиксы */
    private array $importFilters = [];
    /** @var ?list<array{network: int, prefix: int, asn: int, maxLength: int}> ROA для проверки происхождения; null — проверки нет */
    private ?array $roas = null;

    /** @param list<array{0: int, 1: int}> $announce префиксы, объявляемые сверх подключённых LAN */
    public function __construct(IpNode $router, public readonly int $asn, array $announce)
    {
        parent::__construct($router);
        foreach ($router->addressedPorts() as $port) {
            $peer = $port->link->other($port)->node;
            if ($peer->type !== 'router') {
                $network = Ip::network($port->ip, $port->prefix);
                $this->originated["$network/{$port->prefix}"] = [$network, $port->prefix];
            }
        }
        foreach ($announce as [$network, $prefix]) {
            $key = "$network/$prefix";
            if (!isset($this->originated[$key])) {
                $this->originated[$key] = [$network, $prefix];
                $router->addRoute($network, $prefix, []); // чужой или агрегированный префикс — в Null0
            }
        }
        $router->tcpListen(Message::PORT, $this->accept(...));
    }

    public function describe(): string
    {
        return "BGP: AS {$this->asn}, Router ID {$this->router->routerId()}, объявляет "
            . implode(', ', array_map(static fn(array $p) => long2ip($p[0]) . "/{$p[1]}", $this->originated))
            . ($this->importFilters === [] ? '' : ', фильтры префиксов соседей')
            . ($this->roas === null ? '' : ', проверка RPKI (ROV)');
    }

    /**
     * Фильтр префиксов для соседа за портом: принимаются только префиксы внутри перечисленных.
     *
     * @param list<array{0: int, 1: int}> $prefixes
     */
    public function filterImports(Port $port, array $prefixes): void
    {
        $this->importFilters[spl_object_id($port)] = $prefixes;
    }

    /** @param list<array{network: int, prefix: int, asn: int, maxLength: int}> $roas */
    public function validateOrigins(array $roas): void
    {
        $this->roas = $roas;
    }

    /** Сосед BGP; вызывается при сборке сети. */
    public function addPeer(string $address, string $local, int $asn, ?Port $port, string $peerRouterId): void
    {
        $this->sessions[$address] = [
            'address' => $address, 'local' => $local, 'asn' => $asn, 'ebgp' => $asn !== $this->asn, 'port' => $port,
            'active' => ip2long($this->router->routerId()) < ip2long($peerRouterId),
            'state' => 'Idle', 'connection' => null, 'buffer' => '', 'heard' => 0, 'routerId' => null,
        ];
    }

    public function start(): void
    {
        $this->decide(array_keys($this->originated));
        foreach ($this->sessions as $address => $session) {
            if ($session['active']) {
                $this->connect($address);
            }
        }
        $this->keepaliveLoop();
    }

    public function linkChanged(Port $port, bool $up): void
    {
        foreach ($this->sessions as $address => $session) {
            if ($session['port'] !== $port) {
                continue;
            }
            if (!$up && $session['state'] !== 'Idle') {
                $this->down($address, 'канал отключён (fast external fallover)', notify: false);
            } elseif ($up && $session['active'] && $session['state'] === 'Idle') {
                $this->connect($address);
            }
        }
    }

    protected function clear(): void
    {
        foreach ($this->sessions as &$session) {
            $session['state'] = 'Idle';
            $session['connection'] = null;
            $session['buffer'] = '';
        }
        unset($session);
        $this->ribIn = $this->ribOut = $this->best = [];
        $this->install();
    }

    // --- сессии ---------------------------------------------------------------------

    private function connect(string $address): void
    {
        $session = &$this->sessions[$address];
        if ($session['state'] !== 'Idle') {
            return;
        }
        $connection = $this->router->tcpOpen($address, Message::PORT, $session['local']);
        if ($connection === null) {
            unset($session);
            $this->timer(self::CONNECT_RETRY, fn() => $this->connect($address));

            return;
        }
        $session['state'] = 'Connect';
        $session['connection'] = $connection;
        unset($session);
        $this->attach($address, $connection);
        $connection->onConnected = fn() => $this->opened($address);
        $connection->connect();
    }

    private function accept(TcpConnection $connection): void
    {
        $address = $connection->remoteIp;
        $session = $this->sessions[$address] ?? null;
        if ($session === null || $session['active'] || $session['state'] !== 'Idle') {
            $connection->close(); // незнакомый сосед или сессия уже есть

            return;
        }
        $this->sessions[$address]['connection'] = $connection;
        $this->attach($address, $connection);
        $this->opened($address);
    }

    private function attach(string $address, TcpConnection $connection): void
    {
        $connection->onData = function (string $data) use ($address, $connection): void {
            if ($this->sessions[$address]['connection'] === $connection) {
                $this->receive($address, $data);
            }
        };
        $connection->onEof = function () use ($address, $connection): void {
            if ($this->sessions[$address]['connection'] === $connection) {
                $this->down($address, 'сосед закрыл соединение', notify: false);
            }
        };
        $connection->onError = function (string $reason) use ($address, $connection): void {
            if ($this->sessions[$address]['connection'] === $connection) {
                $this->down($address, "TCP: $reason", notify: false);
            }
        };
    }

    private function opened(string $address): void
    {
        $this->sessions[$address]['state'] = 'OpenSent';
        $this->send($address, Message::open($this->asn, self::HOLD, $this->router->routerId()));
        $this->holdTimer($address);
    }

    private function receive(string $address, string $data): void
    {
        $session = &$this->sessions[$address];
        $session['buffer'] .= $data;
        $messages = Message::split($session['buffer']);
        $session['heard'] = ++$this->heard;
        unset($session);
        $this->holdTimer($address);
        foreach ($messages as $message) {
            $state = $this->sessions[$address]['state'];
            if ($message['type'] === Message::NOTIFICATION) {
                $this->down($address, 'получено NOTIFICATION', notify: false);

                return;
            }
            if ($message['type'] === Message::OPEN && $state === 'OpenSent') {
                $open = Message::decodeOpen($message['body']);
                if ($open['asn'] !== $this->sessions[$address]['asn']) {
                    $this->down($address, "сосед из AS {$open['asn']} вместо {$this->sessions[$address]['asn']}", notify: true);

                    return;
                }
                $this->sessions[$address]['routerId'] = $open['routerId'];
                $this->sessions[$address]['state'] = 'OpenConfirm';
                $this->send($address, Message::keepalive());
            } elseif ($message['type'] === Message::KEEPALIVE && $state === 'OpenConfirm') {
                $this->sessions[$address]['state'] = 'Established';
                $session = $this->sessions[$address];
                $this->router->log(sprintf('BGP: сессия с %s (AS %d, %s) → Established', $address, $session['asn'], $session['ebgp'] ? 'eBGP' : 'iBGP'));
                $this->ribOut[$address] = [];
                $this->export(array_keys($this->best), [$address]);
            } elseif ($message['type'] === Message::UPDATE && $state === 'Established') {
                $this->update($address, Message::decodeUpdate($message['body']));
            }
        }
    }

    private function down(string $address, string $reason, bool $notify): void
    {
        $session = &$this->sessions[$address];
        if ($session['state'] === 'Idle') {
            return;
        }
        $wasEstablished = $session['state'] === 'Established';
        $connection = $session['connection'];
        $session['state'] = 'Idle';
        $session['connection'] = null;
        $session['buffer'] = '';
        $active = $session['active'];
        unset($session);
        if ($connection !== null && $connection->canSend()) {
            if ($notify) {
                $connection->send(Message::notification(Message::CEASE));
            }
            $connection->close();
        }
        $this->router->log("BGP: сессия с $address → Idle: $reason");
        unset($this->ribOut[$address]);
        if ($wasEstablished && isset($this->ribIn[$address])) {
            $affected = array_keys($this->ribIn[$address]);
            unset($this->ribIn[$address]);
            $this->decide($affected);
        }
        if ($active) {
            $this->timer(self::CONNECT_RETRY, fn() => $this->connect($address));
        }
    }

    private function holdTimer(string $address): void
    {
        $heard = $this->sessions[$address]['heard'];
        $this->timer(self::HOLD, function () use ($address, $heard): void {
            $session = $this->sessions[$address];
            if ($session['state'] !== 'Idle' && $session['heard'] === $heard) {
                if ($session['connection']?->canSend()) {
                    $session['connection']->send(Message::notification(Message::HOLD_EXPIRED));
                }
                $this->down($address, 'истёк hold timer (30 с без сообщений)', notify: false);
            }
        });
    }

    private function keepaliveLoop(): void
    {
        foreach ($this->sessions as $address => $session) {
            if (in_array($session['state'], ['OpenConfirm', 'Established'], true)) {
                $this->send($address, Message::keepalive());
            }
        }
        $this->timer(self::KEEPALIVE, $this->keepaliveLoop(...));
    }

    private function send(string $address, string $message): void
    {
        $connection = $this->sessions[$address]['connection'];
        if ($connection !== null && $connection->canSend()) {
            $connection->send($message);
        }
    }

    // --- пути -------------------------------------------------------------------------

    /** @param array{withdrawn: list<array{0: int, 1: int}>, prefixes: list<array{0: int, 1: int}>, path: ?Path} $update */
    private function update(string $address, array $update): void
    {
        $affected = [];
        foreach ($update['withdrawn'] as [$network, $prefix]) {
            unset($this->ribIn[$address]["$network/$prefix"]);
            $affected[] = "$network/$prefix";
        }
        foreach ($update['prefixes'] as [$network, $prefix]) {
            $key = "$network/$prefix";
            $affected[] = $key;
            if (in_array($this->asn, $update['path']['asPath'], true)) {
                unset($this->ribIn[$address][$key]); // своя AS в пути — петля

                continue;
            }
            $rejected = $this->rejection($address, $network, $prefix, $update['path']['asPath']);
            if ($rejected !== null) {
                unset($this->ribIn[$address][$key]);
                $this->router->log(sprintf('BGP: %s от %s (AS_PATH %s) отклонён: %s', self::name($key), $address, implode(' ', $update['path']['asPath']), $rejected));

                continue;
            }
            $this->ribIn[$address][$key] = $update['path'];
        }
        $this->decide($affected);
    }

    /**
     * Причина не принимать маршрут: фильтр префиксов соседа и проверка RPKI; null — маршрут принимается.
     *
     * @param list<int> $asPath
     */
    private function rejection(string $address, int $network, int $prefix, array $asPath): ?string
    {
        $reasons = [];
        $port = $this->sessions[$address]['port'];
        $allowed = $port === null ? null : ($this->importFilters[spl_object_id($port)] ?? null);
        if ($allowed !== null && !array_filter($allowed, static fn(array $a) => $prefix >= $a[1] && ($network & Ip::mask($a[1])) === $a[0])) {
            $reasons[] = 'нет в фильтре префиксов соседа';
        }
        if ($this->roas !== null) {
            $origin = $asPath === [] ? $this->asn : $asPath[array_key_last($asPath)];
            $covering = array_filter($this->roas, static fn(array $roa) => $prefix >= $roa['prefix'] && ($network & Ip::mask($roa['prefix'])) === $roa['network']);
            $valid = array_filter($covering, static fn(array $roa) => $roa['asn'] === $origin && $prefix <= $roa['maxLength']);
            if ($covering !== [] && $valid === []) {
                $reasons[] = 'RPKI Invalid — ' . implode('; ', array_map(static fn(array $roa) => sprintf(
                    'ROA %s/%d разрешает AS %d до /%d',
                    long2ip($roa['network']),
                    $roa['prefix'],
                    $roa['asn'],
                    $roa['maxLength'],
                ), $covering)) . ", а маршрут /$prefix от AS $origin";
            }
        }

        return $reasons === [] ? null : implode('; ', $reasons);
    }

    /** @param list<string> $keys пересчитать лучший путь к этим сетям */
    private function decide(array $keys): void
    {
        $changed = [];
        foreach (array_unique($keys) as $key) {
            $candidates = [];
            if (isset($this->originated[$key])) {
                $candidates[] = ['path' => ['asPath' => [], 'nextHop' => '0.0.0.0', 'localPref' => self::LOCAL_PREF], 'peer' => null];
            }
            foreach ($this->ribIn as $peer => $paths) {
                if (isset($paths[$key]) && $this->sessions[$peer]['state'] === 'Established') {
                    $candidates[] = ['path' => $paths[$key], 'peer' => (string) $peer];
                }
            }
            usort($candidates, fn(array $x, array $y) => $this->rank($x) <=> $this->rank($y));
            $best = $candidates[0] ?? null;
            if ($best !== ($this->best[$key] ?? null)) {
                $changed[] = $key;
                if ($best === null) {
                    unset($this->best[$key]);
                    $this->router->log('BGP: ' . self::name($key) . ' недостижима — путь отозван');
                } else {
                    $this->best[$key] = $best;
                    if ($best['peer'] !== null) {
                        $this->router->log(sprintf(
                            'BGP: лучший путь к %s — AS_PATH %s через %s',
                            self::name($key),
                            implode(' ', $best['path']['asPath']) ?: '(своя AS)',
                            $best['path']['nextHop'],
                        ));
                    }
                }
            }
        }
        if ($changed !== []) {
            $this->install();
            $this->export($changed, array_keys(array_filter($this->sessions, static fn(array $s) => $s['state'] === 'Established')));
        }
    }

    /** @return list<int|float> ключ сортировки: меньше — лучше */
    private function rank(array $candidate): array
    {
        if ($candidate['peer'] === null) {
            return [0];
        }
        $session = $this->sessions[$candidate['peer']];

        return [1, -($candidate['path']['localPref'] ?? self::LOCAL_PREF), count($candidate['path']['asPath']), $session['ebgp'] ? 0 : 1, ip2long($session['routerId'] ?? $candidate['peer'])];
    }

    private function install(): void
    {
        $routes = ['ebgp' => [], 'ibgp' => []];
        foreach ($this->best as $key => $best) {
            if ($best['peer'] === null) {
                continue;
            }
            [$network, $prefix] = array_map('intval', explode('/', (string) $key));
            $routes[$this->sessions[$best['peer']]['ebgp'] ? 'ebgp' : 'ibgp'][] = [
                'network' => $network,
                'prefix' => $prefix,
                'hops' => [['gateway' => $best['path']['nextHop'], 'port' => null]], // рекурсивно: путь до NEXT_HOP
                'metric' => count($best['path']['asPath']),
            ];
        }
        foreach ($routes as $source => $list) {
            $this->router->setRoutes($source, $list, 'BGP');
        }
    }

    /**
     * Отправляет соседям изменения по сетям: объявления, сгруппированные по атрибутам, и отзывы.
     *
     * @param list<string> $keys
     * @param list<string> $peers
     */
    private function export(array $keys, array $peers): void
    {
        foreach ($peers as $peer) {
            $session = $this->sessions[$peer];
            $groups = [];
            $withdrawn = [];
            foreach ($keys as $key) {
                $best = $this->best[$key] ?? null;
                $path = null;
                if ($best !== null && $best['peer'] !== $peer
                    && ($session['ebgp'] || $best['peer'] === null || $this->sessions[$best['peer']]['ebgp'])) {
                    $path = $session['ebgp']
                        ? ['asPath' => [$this->asn, ...$best['path']['asPath']], 'nextHop' => $session['connection']->localIp, 'localPref' => null]
                        : ['asPath' => $best['path']['asPath'], 'nextHop' => $session['connection']->localIp, 'localPref' => $best['path']['localPref'] ?? self::LOCAL_PREF];
                }
                $signature = $path === null ? null : json_encode($path);
                if ($signature === ($this->ribOut[$peer][$key] ?? null)) {
                    continue;
                }
                [$network, $prefix] = array_map('intval', explode('/', (string) $key));
                if ($signature === null) {
                    unset($this->ribOut[$peer][$key]);
                    $withdrawn[] = [$network, $prefix];
                } else {
                    $this->ribOut[$peer][$key] = $signature;
                    $groups[$signature]['path'] = $path;
                    $groups[$signature]['prefixes'][] = [$network, $prefix];
                }
            }
            if ($withdrawn !== []) {
                $this->send($peer, Message::update($withdrawn, [], null));
            }
            foreach ($groups as $group) {
                $this->send($peer, Message::update([], $group['prefixes'], $group['path']));
            }
        }
    }

    private static function name(string $key): string
    {
        [$network, $prefix] = explode('/', $key);

        return long2ip((int) $network) . "/$prefix";
    }
}
