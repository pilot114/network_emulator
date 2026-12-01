<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Routing;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Proto\Ip;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Ospf as Packet;

/**
 * OSPFv2 (RFC 2328), одна область 0. Протокол состояния каналов: каждый маршрутизатор описывает
 * свои каналы в Router-LSA, рассылает его всем (flooding) и по общей базе считает кратчайшие пути
 * (SPF, алгоритм Дейкстры). Равноценные пути дают несколько следующих хопов (ECMP).
 *
 * Соседство: Hello каждые 10 с на 224.0.0.5 → 2-Way (сосед видит нас в своём Hello) → ExStart
 * (выбор ведущего по Router ID) → Exchange (заголовки LSA в DB Description) → Loading (LS Request,
 * LS Update) → Full. Все интерфейсы — точка-многоточка: соседство с каждым маршрутизатором сегмента,
 * без выборов DR/BDR и Network-LSA. Пропажа несущей замечается сразу, тихий отказ — через 40 с без Hello.
 * Стоимость интерфейса — 10 Гбит/с, делённые на его скорость. Старение LSA не моделируется.
 *
 * @phpstan-import-type Lsa from Packet
 */
final class Ospf extends RoutingProtocol
{
    private const HELLO = 10;
    private const DEAD = 40;
    private const RETRANSMIT = 5.0;
    private const SPF_DELAY = 0.05;
    private const REFERENCE_BANDWIDTH = 10_000_000_000;
    private const INITIAL_SEQ = 0x80000001;

    public readonly string $routerId;
    /**
     * @var array<int, array<string, array{state: string, address: string, port: Port, master: bool, seq: int, requests: list<string>, retransmit: array<string, true>, heard: int, lastDd: ?Packet, sentHeaders: bool}>>
     *      порт → Router ID соседа → сосед
     */
    private array $neighbors = [];
    /** @var array<string, Lsa> база состояния каналов: Router ID → его Router-LSA */
    private array $lsdb = [];
    private int $seq = self::INITIAL_SEQ - 1;
    private bool $spfPending = false;
    private int $heard = 0;

    public function __construct(IpNode $router)
    {
        parent::__construct($router);
        $this->routerId = $router->routerId();
        $router->ipListen(Packet::PROTOCOL, $this->receive(...));
        $router->joinGroup(Packet::ALL_ROUTERS);
    }

    public function describe(): string
    {
        return "OSPF: Router ID {$this->routerId}, область 0, hello 10 с, dead 40 с";
    }

    public function start(): void
    {
        $this->originate();
        $this->helloLoop();
    }

    public function linkChanged(Port $port, bool $up): void
    {
        if (!$up) {
            foreach (array_keys($this->neighbors[spl_object_id($port)] ?? []) as $id) {
                $this->neighborDown($port, $id, 'канал отключён');
            }
        } else {
            $this->sendHello($port);
        }
        $this->originate();
    }

    protected function clear(): void
    {
        $this->neighbors = $this->lsdb = [];
        $this->spfPending = false;
        $this->seq = self::INITIAL_SEQ - 1;
        $this->router->setRoutes('ospf', [], 'OSPF');
    }

    // --- Hello и соседство --------------------------------------------------------

    private function helloLoop(): void
    {
        foreach ($this->router->addressedPorts() as $port) {
            $this->sendHello($port);
        }
        $this->timer(self::HELLO, $this->helloLoop(...));
    }

    private function sendHello(Port $port): void
    {
        $neighbors = array_keys($this->neighbors[spl_object_id($port)] ?? []);
        $this->send($port, Packet::ALL_ROUTERS, Packet::hello($this->routerId, $port->prefix, self::HELLO, self::DEAD, array_map('strval', $neighbors)));
    }

    private function receive(Ipv4 $ip, Port $port): void
    {
        $packet = Packet::decode($ip->payload);
        if ($packet->routerId === $this->routerId || !Ip::inSubnet($ip->src, Ip::network($port->ip, $port->prefix), $port->prefix)) {
            return;
        }
        if ($packet->type === Packet::HELLO) {
            $this->receiveHello($port, $ip->src, $packet);

            return;
        }
        $neighbor = $this->neighbors[spl_object_id($port)][$packet->routerId] ?? null;
        if ($neighbor === null || $neighbor['state'] === 'Init') {
            return;
        }
        match ($packet->type) {
            Packet::DD => $this->receiveDd($port, $packet),
            Packet::LSR => $this->receiveLsr($port, $packet),
            Packet::LSU => $this->receiveLsu($port, $packet),
            Packet::LSACK => $this->receiveAck($port, $packet),
        };
    }

    private function receiveHello(Port $port, string $address, Packet $hello): void
    {
        if ($hello->body['interval'] !== self::HELLO || $hello->body['dead'] !== self::DEAD) {
            return; // несовпадение таймеров: соседство невозможно
        }
        $key = spl_object_id($port);
        $id = $hello->routerId;
        $known = isset($this->neighbors[$key][$id]);
        $this->neighbors[$key][$id] ??= [
            'state' => 'Init', 'address' => $address, 'port' => $port, 'master' => false, 'seq' => 0,
            'requests' => [], 'retransmit' => [], 'heard' => 0, 'lastDd' => null, 'sentHeaders' => false,
        ];
        $neighbor = &$this->neighbors[$key][$id];
        $heard = $neighbor['heard'] = ++$this->heard;
        $this->timer(self::DEAD, function () use ($port, $id, $heard): void {
            if (($this->neighbors[spl_object_id($port)][$id]['heard'] ?? null) === $heard) {
                $this->neighborDown($port, $id, 'нет Hello 40 с');
                $this->originate();
            }
        });
        $seesUs = in_array($this->routerId, $hello->body['neighbors'], true);
        if (!$known) {
            unset($neighbor);
            $this->sendHello($port); // ускоренный ответ новому соседу
            $neighbor = &$this->neighbors[$key][$id];
        }
        if ($neighbor['state'] === 'Init' && $seesUs) {
            // 2-Way: соседство с каждым маршрутизатором сегмента — сразу к обмену базами
            $neighbor['state'] = 'ExStart';
            $neighbor['seq'] = $this->router->sim->rng->getInt(1, 0xFFFF);
            $this->router->log("OSPF: сосед {$id} ({$address}, {$port->name}): 2-Way → ExStart");
            unset($neighbor);
            $this->sendDd($port, $id, Packet::DD_INIT | Packet::DD_MORE | Packet::DD_MASTER, []);
        } elseif (!$seesUs && $neighbor['state'] !== 'Init') {
            unset($neighbor);
            $this->neighborDown($port, $id, 'сосед перезапустился (нас нет в его Hello)');
            $this->originate();
        }
    }

    private function neighborDown(Port $port, string $id, string $reason): void
    {
        $neighbor = $this->neighbors[spl_object_id($port)][$id] ?? null;
        if ($neighbor === null) {
            return;
        }
        unset($this->neighbors[spl_object_id($port)][$id]);
        if ($neighbor['state'] === 'Full') {
            $this->router->log("OSPF: сосед {$id} ({$neighbor['address']}) → Down: $reason");
        }
    }

    // --- обмен базами (DB Description) -----------------------------------------------

    /** @param list<array{age: int, adv: string, seq: int}> $lsas */
    private function sendDd(Port $port, string $id, int $flags, array $lsas): void
    {
        $neighbor = &$this->neighbors[spl_object_id($port)][$id];
        $packet = new Packet(Packet::DD, $this->routerId, ['flags' => $flags, 'seq' => $neighbor['seq'], 'lsas' => $lsas]);
        $neighbor['lastDd'] = $packet;
        $this->send($port, $neighbor['address'], $packet);
        // ведущий повторяет DD, пока ведомый не ответит
        if ($neighbor['state'] === 'ExStart' || ($neighbor['master'] && $neighbor['state'] === 'Exchange')) {
            $seq = $neighbor['seq'];
            $this->timer(self::RETRANSMIT, function () use ($port, $id, $seq, $packet): void {
                $current = $this->neighbors[spl_object_id($port)][$id] ?? null;
                if ($current !== null && $current['seq'] === $seq && in_array($current['state'], ['ExStart', 'Exchange'], true) && $current['lastDd'] === $packet) {
                    $this->send($port, $current['address'], $packet);
                }
            });
        }
    }

    private function receiveDd(Port $port, Packet $dd): void
    {
        $key = spl_object_id($port);
        $id = $dd->routerId;
        $neighbor = &$this->neighbors[$key][$id];
        $flags = $dd->body['flags'];
        $all = array_values($this->lsdb);
        if ($neighbor['state'] === 'ExStart') {
            if (($flags & Packet::DD_INIT) && ($flags & Packet::DD_MASTER) && $dd->body['lsas'] === [] && ip2long($id) > ip2long($this->routerId)) {
                // сосед — ведущий: принимаем его номер и отвечаем своими заголовками
                $neighbor['master'] = false;
                $neighbor['seq'] = $dd->body['seq'];
                $neighbor['state'] = 'Exchange';
                unset($neighbor);
                $this->sendDd($port, $id, 0, $all);

                return;
            }
            if (!($flags & Packet::DD_INIT) && !($flags & Packet::DD_MASTER) && $dd->body['seq'] === $neighbor['seq'] && ip2long($id) < ip2long($this->routerId)) {
                $neighbor['master'] = true;
                $neighbor['state'] = 'Exchange';
            } else {
                return;
            }
        }
        if ($neighbor['state'] !== 'Exchange') {
            if ($dd->body['seq'] === $neighbor['seq'] && !$neighbor['master'] && $neighbor['lastDd'] !== null) {
                $this->send($port, $neighbor['address'], $neighbor['lastDd']); // повтор от ведущего: наш ответ потерялся
            }

            return;
        }
        if ($neighbor['master']) {
            if ($dd->body['seq'] !== $neighbor['seq']) {
                return;
            }
            $this->learnHeaders($neighbor, $dd->body['lsas']);
            if (!$neighbor['sentHeaders']) {
                // свои заголовки ещё не отправлены: следующий DD с ними, без флага M
                $neighbor['sentHeaders'] = true;
                $neighbor['seq']++;
                unset($neighbor);
                $this->sendDd($port, $id, Packet::DD_MASTER, $all);

                return;
            }
            $this->exchangeDone($port, $id);

            return;
        }
        // ведомый: повтор ведущего — повторяем ответ, новый номер — отвечаем пустым DD
        if ($dd->body['seq'] === $neighbor['seq']) {
            $this->send($port, $neighbor['address'], $neighbor['lastDd']);

            return;
        }
        if ($dd->body['seq'] !== $neighbor['seq'] + 1) {
            return;
        }
        $neighbor['seq'] = $dd->body['seq'];
        $this->learnHeaders($neighbor, $dd->body['lsas']);
        unset($neighbor);
        $this->sendDd($port, $id, 0, []);
        if (!($flags & Packet::DD_MORE)) {
            $this->exchangeDone($port, $id);
        }
    }

    /**
     * @param array<string, mixed> $neighbor
     * @param list<array{age: int, adv: string, seq: int}> $headers
     */
    private function learnHeaders(array &$neighbor, array $headers): void
    {
        foreach ($headers as $header) {
            $known = $this->lsdb[$header['adv']] ?? null;
            if ($known === null || $header['seq'] > $known['seq']) {
                $neighbor['requests'][] = $header['adv'];
            }
        }
    }

    private function exchangeDone(Port $port, string $id): void
    {
        $neighbor = &$this->neighbors[spl_object_id($port)][$id];
        if ($neighbor['requests'] === []) {
            unset($neighbor);
            $this->full($port, $id);

            return;
        }
        $neighbor['state'] = 'Loading';
        $requests = $neighbor['requests'];
        unset($neighbor);
        $this->sendLsr($port, $id, $requests);
    }

    /** @param list<string> $requests */
    private function sendLsr(Port $port, string $id, array $requests): void
    {
        $neighbor = $this->neighbors[spl_object_id($port)][$id];
        $this->send($port, $neighbor['address'], new Packet(Packet::LSR, $this->routerId, ['requests' => $requests]));
        $this->timer(self::RETRANSMIT, function () use ($port, $id): void {
            $current = $this->neighbors[spl_object_id($port)][$id] ?? null;
            if ($current !== null && $current['state'] === 'Loading' && $current['requests'] !== []) {
                $this->sendLsr($port, $id, $current['requests']);
            }
        });
    }

    private function full(Port $port, string $id): void
    {
        $neighbor = &$this->neighbors[spl_object_id($port)][$id];
        $neighbor['state'] = 'Full';
        $this->router->log("OSPF: сосед {$id} ({$neighbor['address']}, {$port->name}) → Full");
        unset($neighbor);
        $this->originate();
    }

    // --- рассылка LSA -----------------------------------------------------------------

    private function receiveLsr(Port $port, Packet $lsr): void
    {
        $lsas = array_values(array_filter(array_map(fn(string $adv) => $this->lsdb[$adv] ?? null, $lsr->body['requests'])));
        if ($lsas !== []) {
            $this->send($port, $this->neighbors[spl_object_id($port)][$lsr->routerId]['address'], new Packet(Packet::LSU, $this->routerId, ['lsas' => $lsas]));
        }
    }

    private function receiveLsu(Port $port, Packet $lsu): void
    {
        $key = spl_object_id($port);
        $from = $lsu->routerId;
        $acks = [];
        foreach ($lsu->body['lsas'] as $lsa) {
            $acks[] = $lsa;
            $known = $this->lsdb[$lsa['adv']] ?? null;
            if ($lsa['adv'] === $this->routerId) {
                if ($known === null || $lsa['seq'] >= $known['seq']) {
                    // наш LSA прежней жизни (до перезапуска) новее текущего — перебиваем номером выше
                    $this->seq = $lsa['seq'];
                    $this->originate(force: true);
                }
                continue;
            }
            if ($known !== null && $lsa['seq'] <= $known['seq']) {
                continue;
            }
            $this->lsdb[$lsa['adv']] = $lsa;
            $this->flood($lsa, $port, $from);
            $this->scheduleSpf();
        }
        if (isset($this->neighbors[$key][$from])) {
            $neighbor = &$this->neighbors[$key][$from];
            $neighbor['requests'] = array_values(array_diff($neighbor['requests'], array_column($lsu->body['lsas'], 'adv')));
            $loaded = $neighbor['state'] === 'Loading' && $neighbor['requests'] === [];
            unset($neighbor);
            if ($loaded) {
                $this->full($port, $from);
            }
        }
        if ($acks !== []) {
            $this->send($port, Packet::ALL_ROUTERS, new Packet(Packet::LSACK, $this->routerId, ['lsas' => $acks]));
        }
    }

    private function receiveAck(Port $port, Packet $ack): void
    {
        $neighbor = &$this->neighbors[spl_object_id($port)][$ack->routerId];
        foreach ($ack->body['lsas'] as $header) {
            if (($this->lsdb[$header['adv']]['seq'] ?? null) === $header['seq']) {
                unset($neighbor['retransmit'][$header['adv']]);
            }
        }
    }

    /**
     * Новый LSA — всем соседям в Exchange и дальше, кроме того, от кого он пришёл.
     *
     * @param Lsa $lsa
     */
    private function flood(array $lsa, ?Port $fromPort, ?string $fromId): void
    {
        foreach ($this->neighbors as $neighbors) {
            foreach ($neighbors as $id => $neighbor) {
                if (!in_array($neighbor['state'], ['Exchange', 'Loading', 'Full'], true) || ($neighbor['port'] === $fromPort && $id === $fromId)) {
                    continue;
                }
                $this->neighbors[spl_object_id($neighbor['port'])][$id]['retransmit'][$lsa['adv']] = true;
                $this->sendLsu($neighbor['port'], (string) $id, $lsa);
            }
        }
    }

    /** @param Lsa $lsa */
    private function sendLsu(Port $port, string $id, array $lsa): void
    {
        $neighbor = $this->neighbors[spl_object_id($port)][$id] ?? null;
        if ($neighbor === null) {
            return;
        }
        $this->send($port, $neighbor['address'], new Packet(Packet::LSU, $this->routerId, ['lsas' => [['age' => $lsa['age'] + 1] + $lsa]]));
        $this->timer(self::RETRANSMIT, function () use ($port, $id, $lsa): void {
            $current = $this->neighbors[spl_object_id($port)][$id] ?? null;
            if ($current !== null && isset($current['retransmit'][$lsa['adv']]) && ($this->lsdb[$lsa['adv']]['seq'] ?? null) === $lsa['seq']) {
                $this->sendLsu($port, $id, $lsa);
            }
        });
    }

    /** Наш Router-LSA: соседи в Full (point-to-point) и подсети работающих интерфейсов (stub). */
    private function originate(bool $force = false): void
    {
        $links = [];
        foreach ($this->router->addressedPorts() as $port) {
            if (!$port->link->isUp()) {
                continue;
            }
            $cost = $this->cost($port);
            foreach ($this->neighbors[spl_object_id($port)] ?? [] as $id => $neighbor) {
                if ($neighbor['state'] === 'Full') {
                    $links[] = ['id' => (string) $id, 'data' => $port->ip, 'type' => Packet::LINK_P2P, 'metric' => $cost];
                }
            }
            $links[] = ['id' => long2ip(Ip::network($port->ip, $port->prefix)), 'data' => long2ip(Ip::mask($port->prefix)), 'type' => Packet::LINK_STUB, 'metric' => $cost];
        }
        $current = $this->lsdb[$this->routerId] ?? null;
        if (!$force && $current !== null && $current['links'] === $links) {
            return;
        }
        $lsa = ['age' => 1, 'adv' => $this->routerId, 'seq' => ++$this->seq, 'links' => $links];
        $this->lsdb[$this->routerId] = $lsa;
        $this->flood($lsa, null, null);
        $this->scheduleSpf();
    }

    private function cost(Port $port): int
    {
        $direction = $port === $port->link->a ? 0 : 1;

        return (int) max(1, min(0xFFFF, round(self::REFERENCE_BANDWIDTH / $port->link->bandwidth[$direction])));
    }

    // --- SPF ----------------------------------------------------------------------------

    private function scheduleSpf(): void
    {
        if (!$this->spfPending) {
            $this->spfPending = true;
            $this->timer(self::SPF_DELAY, function (): void {
                $this->spfPending = false;
                $this->spf();
            }, background: false);
        }
    }

    /** Дейкстра по Router-LSA: связь учитывается, только если её объявили оба конца. */
    private function spf(): void
    {
        $distance = [$this->routerId => 0];
        /** @var array<string, array<string, array{gateway: string, port: Port}>> $hops первые хопы до маршрутизатора */
        $hops = [$this->routerId => []];
        $done = [];
        while (true) {
            $current = null;
            foreach ($distance as $id => $d) {
                $id = (string) $id;
                if (!isset($done[$id]) && ($current === null || $d < $distance[$current])) {
                    $current = $id;
                }
            }
            if ($current === null) {
                break;
            }
            $done[$current] = true;
            foreach ($this->lsdb[$current]['links'] ?? [] as $link) {
                $to = $link['id'];
                if ($link['type'] !== Packet::LINK_P2P || !$this->linksBack($to, $current)) {
                    continue;
                }
                $candidate = $distance[$current] + $link['metric'];
                $via = $current === $this->routerId ? $this->firstHop($link['data'], $to) : $hops[$current];
                if ($via === []) {
                    continue;
                }
                if (!isset($distance[$to]) || $candidate < $distance[$to]) {
                    $distance[$to] = $candidate;
                    $hops[$to] = $via;
                } elseif ($candidate === $distance[$to] && !isset($done[$to])) {
                    $hops[$to] += $via; // равноценный путь — ECMP
                }
            }
        }

        $best = [];
        foreach ($distance as $id => $d) {
            $id = (string) $id;
            if ($id === $this->routerId) {
                continue;
            }
            foreach ($this->lsdb[$id]['links'] as $link) {
                if ($link['type'] !== Packet::LINK_STUB) {
                    continue;
                }
                $network = ip2long($link['id']);
                $prefix = 32 - (int) log(((~ip2long($link['data'])) & 0xFFFFFFFF) + 1, 2);
                if ($this->connected($network, $prefix)) {
                    continue;
                }
                $key = "$network/$prefix";
                $cost = $d + $link['metric'];
                if (!isset($best[$key]) || $cost < $best[$key]['metric']) {
                    $best[$key] = ['network' => $network, 'prefix' => $prefix, 'hops' => $hops[$id], 'metric' => $cost];
                } elseif ($cost === $best[$key]['metric']) {
                    $best[$key]['hops'] += $hops[$id];
                }
            }
        }
        $this->router->setRoutes('ospf', array_values(array_map(static function (array $route) {
            $route['hops'] = array_values($route['hops']);
            ksort($route['hops']);

            return $route;
        }, $best)), 'OSPF');
    }

    private function linksBack(string $from, string $to): bool
    {
        foreach ($this->lsdb[$from]['links'] ?? [] as $link) {
            if ($link['type'] === Packet::LINK_P2P && $link['id'] === $to) {
                return true;
            }
        }

        return false;
    }

    /** @return array<string, array{gateway: string, port: Port}> */
    private function firstHop(string $localAddress, string $neighborId): array
    {
        foreach ($this->router->addressedPorts() as $port) {
            $neighbor = $this->neighbors[spl_object_id($port)][$neighborId] ?? null;
            if ($port->ip === $localAddress && $neighbor !== null && $neighbor['state'] === 'Full') {
                return [$neighbor['address'] => ['gateway' => $neighbor['address'], 'port' => $port]];
            }
        }

        return [];
    }

    private function connected(int $network, int $prefix): bool
    {
        foreach ($this->router->addressedPorts() as $port) {
            if ($port->link->isUp() && $port->prefix === $prefix && Ip::network($port->ip, $prefix) === $network) {
                return true;
            }
        }

        return false;
    }

    private function send(Port $port, string $dst, Packet $packet): void
    {
        $this->router->sendIpOn($port, $dst, Packet::PROTOCOL, $packet->encode());
    }
}
