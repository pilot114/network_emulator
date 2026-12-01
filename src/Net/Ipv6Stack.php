<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Icmp6;
use Oleg\NetworkEmulator\Proto\Ip6;
use Oleg\NetworkEmulator\Proto\Ipv6;
use Oleg\NetworkEmulator\Proto\Mac;

/**
 * Сетевой уровень IPv6 узла: адреса, Neighbor Discovery вместо ARP, SLAAC, маршруты, пересылка.
 *
 * Маршрутизатор объявляет префикс /64 своих портов LAN в Router Advertisement (в ответ на
 * Router Solicitation и раз в 200 с). Хост с SLAAC строит адрес из префикса и MAC (EUI-64),
 * проверяет его уникальность (DAD: NS с адреса ::, 1 с без ответа) и берёт маршрут по умолчанию
 * через link-local адрес маршрутизатора. Маршруты между маршрутизаторами — статические,
 * рассчитанные при загрузке; протоколы маршрутизации IPv6 (OSPFv3, RIPng) не эмулируются.
 */
final class Ipv6Stack
{
    private const NDP_TIMEOUT = 1.0;
    private const NDP_ATTEMPTS = 3;
    private const DAD_TIME = 1.0;
    private const RA_INTERVAL = 200.0;
    private const HOP_LIMIT = 64;
    private const MTU = 1500;

    /** @var list<array{network: string, prefix: int, gateway: ?string, port: Port}> от длинных префиксов к коротким */
    private array $routes = [];
    /** @var array<string, true> */
    private array $addresses = [];
    /** @var array<string, true> */
    private array $groups = [];
    /** @var array<string, string> IPv6 → MAC */
    private array $neighbors = [];
    /** @var array<string, array{port: Port, queue: list<string>, attempts: int, token: int}> */
    private array $pending = [];
    private int $token = 0;
    private int $fragmentId = 0;
    /** @var array<string, array{parts: array<int, string>, total: ?int}> собираемые пакеты */
    private array $reassembly = [];
    /** @var array<int, true> порты хоста, получающие адрес через SLAAC */
    private array $slaac = [];
    private int $epoch = 0;

    public function __construct(private readonly IpNode $node)
    {
    }

    /** Включает IPv6 на порту: link-local адрес и подписка на группы. */
    public function enable(Port $port): void
    {
        if ($port->linkLocal !== null) {
            return;
        }
        $port->linkLocal = Ip6::eui64('fe80::', $port->mac);
        $this->assign($port, $port->linkLocal);
        $this->groups[Ip6::ALL_NODES] = true;
        if ($this->node->type === 'router') {
            $this->groups[Ip6::ALL_ROUTERS] = true;
        }
    }

    public function addStatic(Port $port, string $address, int $prefix): void
    {
        $this->enable($port);
        $port->ip6[] = ['address' => $address, 'prefix' => $prefix];
        $this->assign($port, $address);
        $this->addRoute(Ip6::network($address, $prefix), $prefix, null, $port);
    }

    /** Порт хоста получит адрес из Router Advertisement. */
    public function useSlaac(Port $port): void
    {
        $this->enable($port);
        $this->slaac[spl_object_id($port)] = true;
    }

    public function addRoute(string $network, int $prefix, ?string $gateway, Port $port): void
    {
        $this->routes[] = ['network' => $network, 'prefix' => $prefix, 'gateway' => $gateway, 'port' => $port];
        usort($this->routes, static fn(array $x, array $y) => $y['prefix'] <=> $x['prefix']);
    }

    /** @return list<array{network: string, prefix: int, gateway: ?string, port: Port}> */
    public function routes(): array
    {
        return $this->routes;
    }

    public function owns(string $address): bool
    {
        return isset($this->addresses[$address]);
    }

    public function enabled(): bool
    {
        return $this->addresses !== [];
    }

    /** Есть ли глобальный адрес — без него узел не ходит по IPv6 за пределы канала. */
    public function hasGlobal(): bool
    {
        foreach ($this->node->ports as $port) {
            if ($port->ip6 !== []) {
                return true;
            }
        }

        return false;
    }

    public function sourceFor(string $dst): ?string
    {
        if ($this->owns($dst)) {
            return $dst;
        }
        $route = $this->route($dst);
        if ($route === null) {
            return null;
        }

        return Ip6::isLinkLocal($dst) ? $route['port']->linkLocal : ($route['port']->ip6[0]['address'] ?? null);
    }

    /** Старт узла: хосты просят RA, маршрутизаторы начинают объявлять префиксы. */
    public function start(): void
    {
        $epoch = $this->epoch;
        foreach ($this->node->ports as $port) {
            if ($port->linkLocal === null) {
                continue;
            }
            if ($this->node->type === 'router') {
                $this->advertiseLoop($port, $epoch);
            } else {
                $this->send($port, $port->linkLocal, Ip6::ALL_ROUTERS, Icmp6::routerSolicitation($port->mac), 255);
            }
        }
    }

    /** Выключение: таблица соседей, адреса SLAAC и маршрут по умолчанию из RA теряются. */
    public function reset(): void
    {
        $this->epoch++;
        $this->neighbors = $this->pending = $this->reassembly = [];
        if ($this->node->type !== 'router') {
            $this->routes = array_values(array_filter($this->routes, static fn(array $r) => $r['prefix'] !== 0));
        }
        foreach ($this->node->ports as $port) {
            if (isset($this->slaac[spl_object_id($port)])) {
                foreach ($port->ip6 as $address) {
                    unset($this->addresses[$address['address']], $this->groups[Ip6::solicitedNode($address['address'])]);
                }
                $port->ip6 = [];
                $this->routes = array_values(array_filter($this->routes, static fn(array $r) => $r['port'] !== $port));
            }
        }
    }

    public function linkDown(Port $port): void
    {
        foreach ($this->pending as $ip => $pending) {
            if ($pending['port'] === $port) {
                unset($this->pending[$ip]);
            }
        }
    }

    // --- приём -----------------------------------------------------------------------

    public function receive(Port $port, Ipv6 $packet): void
    {
        $local = $this->owns($packet->dst) || isset($this->groups[$packet->dst]);
        if ($local && $packet->fragment !== null) {
            $packet = $this->reassemble($packet);
            if ($packet === null) {
                return;
            }
        }
        if ($local) {
            if ($packet->protocol === Ipv6::ICMP) {
                $this->receiveIcmp($port, $packet, Icmp6::decode($packet->payload));
            } else {
                $this->node->deliverTransport($packet, $port);
            }

            return;
        }
        if ($this->node->type !== 'router' || Ip6::isMulticast($packet->dst) || Ip6::isLinkLocal($packet->dst)) {
            return;
        }
        if ($packet->ttl <= 1) {
            $this->error($packet, Icmp6::TIME_EXCEEDED, 0, $port);

            return;
        }
        $route = $this->route($packet->dst);
        if ($route === null) {
            $this->error($packet, Icmp6::UNREACHABLE, Icmp6::NO_ROUTE, $port);

            return;
        }
        if (!$this->node->filter($packet, $port, $route['port'])) {
            return;
        }
        $packet->ttl--;
        $encoded = $packet->encode();
        if (strlen($encoded) > $route['port']->link->mtu) {
            // маршрутизаторы IPv6 не фрагментируют: отправителю — Packet Too Big
            $this->error($packet, Icmp6::PACKET_TOO_BIG, 0, $port, $route['port']->link->mtu);

            return;
        }
        $this->transmit($route['port'], $route['gateway'] ?? $packet->dst, $encoded);
    }

    private function receiveIcmp(Port $port, Ipv6 $packet, Icmp6 $icmp): void
    {
        match ($icmp->type) {
            Icmp6::ECHO_REQUEST => $this->send(
                $port,
                $packet->dst,
                $packet->src,
                Icmp6::echo(Icmp6::ECHO_REPLY, $icmp->id(), $icmp->seq(), $icmp->data),
                self::HOP_LIMIT,
                routed: true,
            ),
            Icmp6::NEIGHBOR_SOLICITATION => $this->receiveSolicitation($port, $packet, $icmp),
            Icmp6::NEIGHBOR_ADVERTISEMENT => $this->learn($icmp->target(), $icmp->linkAddress()),
            Icmp6::ROUTER_SOLICITATION => $this->node->type === 'router' ? $this->advertise($port) : null,
            Icmp6::ROUTER_ADVERTISEMENT => $this->receiveAdvertisement($port, $packet, $icmp),
            default => $this->node->notifyIcmp($packet, $icmp),
        };
    }

    private function receiveSolicitation(Port $port, Ipv6 $packet, Icmp6 $icmp): void
    {
        $target = $icmp->target();
        if (!$this->owns($target)) {
            return;
        }
        if ($packet->src === Ip6::UNSPECIFIED) {
            // DAD другого узла с нашим адресом: отвечаем всем узлам
            $this->send($port, $target, Ip6::ALL_NODES, Icmp6::neighborAdvertisement($target, $port->mac, $this->node->type === 'router', false), 255);

            return;
        }
        $this->learn($packet->src, $icmp->linkAddress());
        $this->send($port, $target, $packet->src, Icmp6::neighborAdvertisement($target, $port->mac, $this->node->type === 'router', true), 255);
    }

    private function receiveAdvertisement(Port $port, Ipv6 $packet, Icmp6 $icmp): void
    {
        $this->learn($packet->src, $icmp->linkAddress());
        if ($this->node->type === 'router') {
            return;
        }
        // маршрут по умолчанию из RA берёт любой хост, адрес из префикса — только с SLAAC
        $hasDefault = array_filter($this->routes, static fn(array $r) => $r['prefix'] === 0 && $r['port'] === $port) !== [];
        if (!$hasDefault) {
            $this->addRoute(str_repeat("\0", 16), 0, $packet->src, $port);
        }
        $prefix = $icmp->prefix();
        if (!isset($this->slaac[spl_object_id($port)]) || $prefix === null) {
            return;
        }
        $address = Ip6::eui64($prefix['prefix'], $port->mac);
        if ($this->owns($address) || $prefix['length'] !== 64) {
            return;
        }
        // DAD: никто не должен отозваться на NS о нашем будущем адресе
        $this->groups[Ip6::solicitedNode($address)] = true;
        $this->send($port, Ip6::UNSPECIFIED, Ip6::solicitedNode($address), Icmp6::neighborSolicitation($address, null), 255);
        $epoch = $this->epoch;
        $this->node->sim->after(self::DAD_TIME, function () use ($port, $address, $prefix, $packet, $epoch): void {
            if ($epoch !== $this->epoch || $this->owns($address)) {
                return;
            }
            $port->ip6[] = ['address' => $address, 'prefix' => 64];
            $this->assign($port, $address);
            $this->addRoute(Ip6::network($address, 64), 64, null, $port);
            $this->node->log("SLAAC: адрес $address/64 из префикса {$prefix['prefix']}/64, шлюз {$packet->src}");
        });
    }

    private function learn(string $ip, ?string $mac): void
    {
        if ($mac === null || $ip === Ip6::UNSPECIFIED) {
            return;
        }
        $this->neighbors[$ip] = $mac;
        $pending = $this->pending[$ip] ?? null;
        if ($pending !== null) {
            unset($this->pending[$ip]);
            foreach ($pending['queue'] as $packet) {
                $this->frame($pending['port'], $mac, $packet);
            }
        }
    }

    // --- отправка ----------------------------------------------------------------------

    /** Пакет с IP-уровня узла; false — нет маршрута. */
    public function sendPacket(string $src, string $dst, int $protocol, string $payload, int $ttl): bool
    {
        $packet = new Ipv6($src, $dst, $protocol, $payload, min($ttl, 255));
        if ($this->owns($dst)) {
            $this->node->sim->after(0.0, fn() => $packet->protocol === Ipv6::ICMP
                ? $this->receiveIcmp($this->node->ports[0], $packet, Icmp6::decode($packet->payload))
                : $this->node->deliverTransport($packet, null));

            return true;
        }
        $route = $this->route($dst);
        if ($route === null) {
            return false;
        }
        $mtu = $this->node->pathMtu($dst);
        $encoded = $packet->encode();
        if (strlen($encoded) <= $mtu) {
            $this->transmit($route['port'], $route['gateway'] ?? $dst, $encoded);

            return true;
        }
        // фрагментирует только отправитель — заголовком Fragment, куски кратны 8 байтам
        $size = intdiv($mtu - 48, 8) * 8;
        $id = ++$this->fragmentId;
        for ($start = 0; $start < strlen($payload); $start += $size) {
            $fragment = new Ipv6($src, $dst, $protocol, substr($payload, $start, $size), min($ttl, 255), [
                'offset' => $start >> 3, 'more' => $start + $size < strlen($payload), 'id' => $id,
            ]);
            $this->transmit($route['port'], $route['gateway'] ?? $dst, $fragment->encode());
        }

        return true;
    }

    /** Выходной порт до адреса (для MTU пути). */
    public function portFor(string $dst): ?Port
    {
        return $this->route($dst)['port'] ?? null;
    }

    private function reassemble(Ipv6 $fragment): ?Ipv6
    {
        $key = "{$fragment->src}|{$fragment->dst}|{$fragment->fragment['id']}";
        if (!isset($this->reassembly[$key])) {
            $this->reassembly[$key] = ['parts' => [], 'total' => null];
            $this->node->sim->after(60.0, function () use ($key): void {
                unset($this->reassembly[$key]);
            }, background: true);
        }
        $pending = &$this->reassembly[$key];
        $offset = $fragment->fragment['offset'] << 3;
        $pending['parts'][$offset] = $fragment->payload;
        if (!$fragment->fragment['more']) {
            $pending['total'] = $offset + strlen($fragment->payload);
        }
        if ($pending['total'] === null) {
            return null;
        }
        ksort($pending['parts']);
        $payload = '';
        foreach ($pending['parts'] as $at => $part) {
            if ($at !== strlen($payload)) {
                return null;
            }
            $payload .= $part;
        }
        if (strlen($payload) !== $pending['total']) {
            return null;
        }
        unset($pending, $this->reassembly[$key]);

        return new Ipv6($fragment->src, $fragment->dst, $fragment->protocol, $payload, $fragment->ttl);
    }

    public function sendIcmp(string $dst, Icmp6 $message): bool
    {
        $src = $this->sourceFor($dst);

        return $src !== null && $this->sendPacket($src, $dst, Ipv6::ICMP, $message->encode($src, $dst), self::HOP_LIMIT);
    }

    /** Сообщение об ошибке отправителю пакета, с адреса порта, на который пакет пришёл. */
    public function error(Ipv6 $original, int $type, int $code, ?Port $port, int $mtu = 0): void
    {
        if ($original->protocol === Ipv6::ICMP && Icmp6::decode($original->payload)->isError()) {
            return;
        }
        $src = $port?->ip6[0]['address'] ?? $this->sourceFor($original->src);
        if ($src !== null && !Ip6::isMulticast($original->dst)) {
            $this->sendPacket($src, $original->src, Ipv6::ICMP, Icmp6::error($type, $code, $original->encode(), $mtu)->encode($src, $original->src), self::HOP_LIMIT);
        }
    }

    private function send(Port $port, string $src, string $dst, Icmp6 $message, int $hops, bool $routed = false): void
    {
        $payload = $message->encode($src, $dst);
        if ($routed) {
            $this->sendPacket($src, $dst, Ipv6::ICMP, $payload, $hops);

            return;
        }
        if (!$port->link->isUp()) {
            return;
        }
        $packet = (new Ipv6($src, $dst, Ipv6::ICMP, $payload, $hops))->encode();
        Ip6::isMulticast($dst) ? $this->frame($port, Ip6::multicastMac($dst), $packet) : $this->transmit($port, $dst, $packet);
    }

    private function advertiseLoop(Port $port, int $epoch): void
    {
        if ($epoch !== $this->epoch || !$this->node->up) {
            return;
        }
        $this->advertise($port);
        $this->node->sim->after(self::RA_INTERVAL, fn() => $this->advertiseLoop($port, $epoch), background: true);
    }

    /** RA в порт LAN с префиксом /64; в каналы между маршрутизаторами не объявляем. */
    private function advertise(Port $port): void
    {
        $global = $port->ip6[0] ?? null;
        if ($global === null || $global['prefix'] !== 64 || $port->link->other($port)->node->type === 'router') {
            return;
        }
        $this->send($port, $port->linkLocal, Ip6::ALL_NODES, Icmp6::routerAdvertisement($port->mac, $global['address'], 64, self::MTU), 255);
    }

    /** @return array{network: string, prefix: int, gateway: ?string, port: Port}|null */
    private function route(string $dst): ?array
    {
        foreach ($this->routes as $route) {
            if ($route['port']->link->isUp() && Ip6::inSubnet($dst, $route['network'], $route['prefix'])) {
                return $route;
            }
        }
        if (Ip6::isLinkLocal($dst)) {
            foreach ($this->node->ports as $port) {
                if ($port->linkLocal !== null && $port->link->isUp()) {
                    return ['network' => Ip6::network('fe80::', 64), 'prefix' => 64, 'gateway' => null, 'port' => $port];
                }
            }
        }

        return null;
    }

    private function assign(Port $port, string $address): void
    {
        $this->addresses[$address] = true;
        $this->groups[Ip6::solicitedNode($address)] = true;
    }

    // --- Neighbor Discovery -----------------------------------------------------------

    private function transmit(Port $port, string $nextHop, string $packet): void
    {
        if ($port->link->tunnel !== null) {
            $this->frame($port, $port->link->other($port)->mac, $packet);

            return;
        }
        if (isset($this->neighbors[$nextHop])) {
            $this->frame($port, $this->neighbors[$nextHop], $packet);

            return;
        }
        if (isset($this->pending[$nextHop])) {
            $this->pending[$nextHop]['queue'][] = $packet;

            return;
        }
        $this->pending[$nextHop] = ['port' => $port, 'queue' => [$packet], 'attempts' => 0, 'token' => ++$this->token];
        $this->solicit($nextHop);
    }

    private function solicit(string $ip): void
    {
        $pending = $this->pending[$ip];
        $this->pending[$ip]['attempts']++;
        $port = $pending['port'];
        $src = Ip6::isLinkLocal($ip) ? $port->linkLocal : ($port->ip6[0]['address'] ?? $port->linkLocal);
        $this->send($port, $src, Ip6::solicitedNode($ip), Icmp6::neighborSolicitation($ip, $port->mac), 255);
        $this->node->sim->after(self::NDP_TIMEOUT, function () use ($ip, $pending): void {
            $current = $this->pending[$ip] ?? null;
            if ($current === null || $current['token'] !== $pending['token']) {
                return;
            }
            if ($current['attempts'] < self::NDP_ATTEMPTS) {
                $this->solicit($ip);

                return;
            }
            unset($this->pending[$ip]);
            $this->node->log(sprintf('NDP: %s не отвечает, отброшено пакетов: %d', $ip, count($current['queue'])));
        });
    }

    private function frame(Port $port, string $mac, string $packet): void
    {
        $port->send((new Ethernet($mac, $port->mac, Ethernet::IPV6, $packet))->encode());
    }
}
