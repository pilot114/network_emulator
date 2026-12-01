<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Random\Randomizer;

/**
 * Генерирует описание сети: магистраль из маршрутизаторов (случайное дерево + резервные связи),
 * у каждого маршрутизатора — LAN из коммутатора и хостов; плюс случайный сценарий трафика.
 *
 * Адресация: LAN маршрутизатора rN — 10.N.0.0/24 (шлюз .1, хосты с .10),
 * магистральные каналы — подсети /30 из 172.16.0.0/12.
 * Серверы srvN держат веб-сайт (файлы и видео HLS), трансляцию RTP и BitTorrent-трекер с сидбоксом;
 * srv1 вдобавок DNS-сервер. pcN — клиенты.
 *
 * Сценарий — набор активностей: лёгкие (страница, ping, traceroute) и тяжёлые (скачивание
 * файла, просмотр видео, живая трансляция, торрент-раздача на несколько пиров).
 */
final class Generator
{
    private const TORRENT_FILES = ['ubuntu.iso', 'dataset.tar', 'film.mkv', 'album.flac', 'game.zip'];

    public const MAX_ROUTERS = 250;
    /** Типовые топологии: случайная магистраль, фабрика ЦОД, несколько AS, домашние сети за NAT. */
    public const TOPOLOGIES = ['random', 'leaf-spine', 'multi-as', 'home'];
    public const MAX_HOSTS_PER_LAN = 240;

    public function __construct(private readonly Randomizer $rng)
    {
    }

    /**
     * @param float $noise наибольший BER медных каналов; у оптики помехи на два порядка меньше
     * @param float $heavy доля тяжёлых активностей
     * @return array{nodes: list<array<string, mixed>>, links: list<array<string, mixed>>, traffic: list<array<string, mixed>>}
     */
    public function generate(int $routers, int $hosts, int $extraLinks, float $noise, int $activities, float $heavy, string $topology = 'random'): array
    {
        return match ($topology) {
            'random' => $this->random($routers, $hosts, $extraLinks, $noise, $activities, $heavy),
            'leaf-spine' => $this->leafSpine($routers, $hosts, $activities, $heavy),
            'multi-as' => $this->multiAs($routers, $hosts, $noise, $activities, $heavy),
            'home' => $this->homes($routers, $hosts, $noise, $activities, $heavy),
        };
    }

    /** @return array{nodes: list<array<string, mixed>>, links: list<array<string, mixed>>, traffic: list<array<string, mixed>>} */
    private function random(int $routers, int $hosts, int $extraLinks, float $noise, int $activities, float $heavy): array
    {
        $routerNodes = $switchNodes = $hostNodes = $links = [];
        for ($r = 1; $r <= $routers; $r++) {
            $routerNodes[] = ['name' => "r$r", 'type' => 'router'];
        }

        $pairs = [];
        for ($r = 2; $r <= $routers; $r++) {
            $pairs[$this->rng->getInt(1, $r - 1) . "-$r"] = true;
        }
        $candidates = [];
        for ($i = 1; $i <= $routers; $i++) {
            for ($j = $i + 1; $j <= $routers; $j++) {
                if (!isset($pairs["$i-$j"])) {
                    $candidates[] = "$i-$j";
                }
            }
        }
        $backbone = [...array_keys($pairs), ...array_slice($this->rng->shuffleArray($candidates), 0, $extraLinks)];
        foreach ($backbone as $k => $pair) {
            [$i, $j] = explode('-', $pair);
            $base = ip2long('172.16.0.0') + 4 * $k;
            $medium = $this->rng->nextFloat() < 0.7 ? 'fiber' : 'copper';
            $links[] = $this->link("r$i", long2ip($base + 1) . '/30', "r$j", long2ip($base + 2) . '/30', $medium, $this->uniform(1, 10, 1), $noise);
        }

        $servers = max(1, (int) round($hosts / 4));
        $names = [];
        for ($i = 1; $i <= $hosts; $i++) {
            $names[] = $i <= $servers ? "srv$i" : 'pc' . ($i - $servers);
        }
        $lans = [];
        foreach ($names as $i => $name) {
            $lans[$i % $routers + 1][] = $name;
        }
        $dns = null;
        foreach ($lans as $r => $members) {
            $switch = "sw$r";
            $gateway = "10.$r.0.1";
            $switchNodes[] = ['name' => $switch, 'type' => 'switch'];
            $links[] = $this->link("r$r", "$gateway/24", $switch, null, 'copper', $this->uniform(0.05, 0.5, 2), $noise);
            foreach ($members as $j => $name) {
                $ip = "10.$r.0." . (10 + $j);
                $dns ??= $ip; // srv1 — первый хост первой LAN
                $links[] = $this->link($name, "$ip/24", $switch, null, 'copper', $this->uniform(0.05, 0.5, 2), $noise);
                $host = ['name' => $name, 'type' => 'host', 'gateway' => $gateway, 'dns' => $dns];
                if (str_starts_with($name, 'srv')) {
                    $host['services'] = $name === 'srv1' ? ['dns', 'http', 'stream', 'torrent'] : ['http', 'stream', 'torrent'];
                }
                $hostNodes[] = $host;
            }
        }

        return [
            'nodes' => [...$routerNodes, ...$switchNodes, ...$hostNodes],
            'links' => $links,
            'traffic' => $this->traffic($names, array_slice($names, 0, $servers), array_column($routerNodes, 'name'), $activities, $heavy),
        ];
    }

    /**
     * Фабрика ЦОД leaf-spine: каждый leaf соединён с каждым из двух spine одинаковыми каналами,
     * OSPF раскладывает трафик между стойками по равноценным путям (ECMP). На leaf — стойка серверов.
     *
     * @return array{nodes: list<array<string, mixed>>, links: list<array<string, mixed>>, traffic: list<array<string, mixed>>}
     */
    private function leafSpine(int $leaves, int $hosts, int $activities, float $heavy): array
    {
        $leaves = max(2, $leaves);
        $nodes = [['name' => 'spine1', 'type' => 'router', 'routing' => ['ospf']], ['name' => 'spine2', 'type' => 'router', 'routing' => ['ospf']]];
        $links = [];
        $subnet = 0;
        for ($l = 1; $l <= $leaves; $l++) {
            $nodes[] = ['name' => "leaf$l", 'type' => 'router', 'routing' => ['ospf']];
            foreach ([1, 2] as $s) {
                $base = ip2long('172.16.0.0') + 4 * $subnet++;
                $links[] = ['a' => "spine$s", 'a_ip' => long2ip($base + 1) . '/30', 'b' => "leaf$l", 'b_ip' => long2ip($base + 2) . '/30', 'medium' => 'fiber', 'delay_ms' => 0.01, 'noise' => 0];
            }
        }
        $names = [];
        for ($i = 0; $i < $hosts; $i++) {
            $l = $i % $leaves + 1;
            $name = 'srv' . ($i + 1);
            $names[] = $name;
            $ip = "10.$l.0." . (10 + intdiv($i, $leaves));
            $nodes[] = ['name' => $name, 'type' => 'host', 'gateway' => "10.$l.0.1", 'dns' => '10.1.0.10', 'services' => $i === 0 ? ['dns', 'http', 'https', 'stream', 'torrent'] : ['http', 'https', 'stream', 'torrent']];
            $links[] = ['a' => $name, 'a_ip' => "$ip/24", 'b' => "leaf$l", 'b_ip' => "10.$l.0.1/24", 'medium' => 'fiber', 'delay_ms' => 0.005, 'noise' => 0];
        }
        for ($l = 1; $l <= min($hosts, $leaves); $l++) {
            $nodes[] = ['name' => "tor$l", 'type' => 'switch'];
        }
        $links = $this->mergeLeafPorts($links);

        // OSPF сходится за доли секунды — трафик начинается через секунду
        $traffic = array_map(static fn(array $action) => ['at' => round($action['at'] + 1, 2)] + $action, $this->traffic($names, $names, [], $activities, $heavy));

        return ['nodes' => $nodes, 'links' => $links, 'traffic' => $traffic];
    }

    /**
     * У хоста в leaf-spine свой канал до leaf, а у leaf на всю стойку — один адрес шлюза:
     * хосты стойки подключаются через коммутатор стойки (ToR).
     *
     * @param list<array<string, mixed>> $links
     * @return list<array<string, mixed>>
     */
    private function mergeLeafPorts(array $links): array
    {
        $result = [];
        $racks = [];
        foreach ($links as $link) {
            if (!str_starts_with($link['b'], 'leaf') || !isset($link['b_ip']) || !str_starts_with($link['b_ip'], '10.')) {
                $result[] = $link;
                continue;
            }
            $leaf = $link['b'];
            $rack = 'tor' . substr($leaf, 4);
            if (!isset($racks[$rack])) {
                $racks[$rack] = true;
                $result[] = ['a' => $leaf, 'a_ip' => $link['b_ip'], 'b' => $rack, 'medium' => 'fiber', 'delay_ms' => 0.005, 'noise' => 0];
            }
            $result[] = ['a' => $link['a'], 'a_ip' => $link['a_ip'], 'b' => $rack, 'medium' => 'fiber', 'delay_ms' => 0.005, 'noise' => 0];
        }

        return $result;
    }

    /**
     * Несколько автономных систем по кругу: в каждой два маршрутизатора (OSPF внутри, iBGP между
     * ними), граница — eBGP с соседними AS, своя LAN с сервером и клиентами.
     *
     * @return array{nodes: list<array<string, mixed>>, links: list<array<string, mixed>>, traffic: list<array<string, mixed>>}
     */
    private function multiAs(int $count, int $hosts, float $noise, int $activities, float $heavy): array
    {
        $count = max(2, $count);
        $nodes = $links = [];
        $subnet = 0;
        $p2p = function (string $a, string $b, string $medium, float $delay) use (&$links, &$subnet, $noise): void {
            $base = ip2long('172.16.0.0') + 4 * $subnet++;
            $links[] = $this->link($a, long2ip($base + 1) . '/30', $b, long2ip($base + 2) . '/30', $medium, $delay, $noise);
        };
        for ($a = 1; $a <= $count; $a++) {
            $asn = 65000 + $a;
            foreach (['a', 'b'] as $side) {
                $nodes[] = ['name' => "as$a$side", 'type' => 'router', 'routing' => ['ospf', 'bgp'], 'asn' => $asn];
            }
            $p2p("as{$a}a", "as{$a}b", 'fiber', $this->uniform(0.5, 2, 1));
            $nodes[] = ['name' => "sw$a", 'type' => 'switch'];
            $links[] = $this->link("as{$a}a", "10.$a.0.1/24", "sw$a", null, 'copper', 0.1, $noise);
        }
        for ($a = 1; $a <= $count; $a++) {
            $next = $a % $count + 1;
            if ($count > 2 || $a === 1) {
                $p2p("as{$a}b", "as{$next}a", 'fiber', $this->uniform(5, 20, 1)); // eBGP между соседними AS
            }
        }
        $names = $servers = [];
        for ($i = 0; $i < max($hosts, $count); $i++) {
            $a = $i % $count + 1;
            $name = $i < $count ? "srv$a" : 'pc' . ($i - $count + 1);
            $names[] = $name;
            if ($i < $count) {
                $servers[] = $name;
            }
            $ip = "10.$a.0." . (10 + intdiv($i, $count));
            $nodes[] = ['name' => $name, 'type' => 'host', 'gateway' => "10.$a.0.1", 'dns' => '10.1.0.10']
                + ($i < $count ? ['services' => $i === 0 ? ['dns', 'http', 'stream', 'torrent'] : ['http', 'stream', 'torrent']] : []);
            $links[] = $this->link($name, "$ip/24", "sw$a", null, 'copper', 0.1, $noise);
        }

        // протоколы маршрутизации сходятся несколько секунд — трафик начинается позже
        $traffic = array_map(static fn(array $action) => ['at' => round($action['at'] + 5, 2)] + $action, $this->traffic($names, $servers, [], $activities, $heavy));

        return ['nodes' => $nodes, 'links' => $links, 'traffic' => $traffic];
    }

    /**
     * Домашние сети за NAT провайдера: в каждой квартире маршрутизатор с NAT, точка доступа Wi-Fi
     * и ноутбуки с телефонами по радио; у провайдера — серверы с сайтом (HTTP и HTTPS), видео и торрентами.
     *
     * @return array{nodes: list<array<string, mixed>>, links: list<array<string, mixed>>, traffic: list<array<string, mixed>>}
     */
    private function homes(int $homes, int $hosts, float $noise, int $activities, float $heavy): array
    {
        $homes = max(1, $homes);
        $nodes = [['name' => 'isp', 'type' => 'router'], ['name' => 'dc', 'type' => 'switch']];
        $links = [$this->link('isp', '203.0.113.1/24', 'dc', null, 'fiber', 0.5, 0)];
        $servers = [];
        foreach (['srv1', 'srv2'] as $i => $name) {
            $servers[] = $name;
            $nodes[] = ['name' => $name, 'type' => 'host', 'gateway' => '203.0.113.1', 'dns' => '203.0.113.10', 'services' => $i === 0 ? ['dns', 'http', 'https', 'stream', 'torrent'] : ['http', 'https', 'torrent']];
            $links[] = $this->link($name, '203.0.113.' . (10 + $i) . '/24', 'dc', null, 'fiber', 0.1, 0);
        }
        $names = $servers;
        for ($h = 1; $h <= $homes; $h++) {
            $base = ip2long('198.51.100.0') + 4 * ($h - 1);
            $nodes[] = ['name' => "home$h", 'type' => 'router', 'nat' => ['outside' => 'isp']];
            $nodes[] = ['name' => "wifi$h", 'type' => 'switch'];
            // абонентская линия: асимметричная, с задержкой «последней мили»
            $links[] = $this->link('isp', long2ip($base + 1) . '/30', "home$h", long2ip($base + 2) . '/30', 'copper', $this->uniform(5, 15, 1), $noise)
                + ['bandwidth_mbps' => [$this->rng->getInt(5, 10) * 10, 10]];
            $links[] = ['a' => "home$h", 'a_ip' => "192.168.$h.1/24", 'b' => "wifi$h", 'medium' => 'copper', 'delay_ms' => 0.1, 'noise' => 0];
        }
        for ($i = 0; $i < max($hosts, $homes); $i++) {
            $h = $i % $homes + 1;
            $name = ($i % 2 === 0 ? 'laptop' : 'phone') . ($i + 1);
            $names[] = $name;
            $nodes[] = ['name' => $name, 'type' => 'host', 'gateway' => "192.168.$h.1", 'dns' => '203.0.113.10'];
            $links[] = ['a' => "wifi$h", 'b' => $name, 'b_ip' => "192.168.$h." . (10 + intdiv($i, $homes)) . '/24', 'medium' => 'wireless', 'delay_ms' => 0, 'noise' => $i % 2 === 0 ? 1e-6 : 1e-5];
        }
        $clients = array_values(array_diff($names, $servers));
        // за NAT клиентов снаружи не достать: активности — только от клиентов к серверам
        $traffic = array_values(array_filter(
            $this->traffic($names, $servers, ['isp'], 4 * $activities, $heavy),
            static fn(array $a) => in_array($a['from'], $clients, true) && in_array($a['to'], $servers, true),
        ));
        $traffic = array_slice($traffic, 0, max($activities, 1));

        return ['nodes' => $nodes, 'links' => $links, 'traffic' => $traffic];
    }

    /**
     * @param list<string> $hosts
     * @param list<string> $servers
     * @param list<string> $routers
     * @return list<array<string, mixed>>
     */
    private function traffic(array $hosts, array $servers, array $routers, int $activities, float $heavy): array
    {
        $traffic = [];
        $published = [];
        for ($k = 0; $k < $activities; $k++) {
            $from = $this->pick($hosts);
            $at = $this->uniform(0, max(1.0, $activities * 0.5), 2);
            $targets = array_values(array_diff($hosts, [$from])) ?: $routers;
            $sites = array_values(array_diff($servers, [$from]));
            if ($sites !== [] && $this->rng->nextFloat() < $heavy) {
                array_push($traffic, ...$this->heavyActivity($from, $at, $hosts, $this->pick($sites), $published));
                continue;
            }
            $roll = $this->rng->nextFloat();
            if ($roll < 0.4 && $sites !== []) {
                $path = $this->rng->nextFloat();
                $traffic[] = ['at' => $at, 'from' => $from, 'type' => 'http', 'to' => $this->pick($sites), 'path' => match (true) {
                    $path < 0.7 => '/bytes/' . $this->rng->getInt(20, 500) * 100,
                    $path < 0.9 => '/',
                    default => '/missing',
                }];
            } elseif ($roll < 0.8) {
                $traffic[] = ['at' => $at, 'from' => $from, 'type' => 'ping', 'to' => $this->pick($targets), 'count' => $this->rng->getInt(3, 5)];
            } else {
                $traffic[] = ['at' => $at, 'from' => $from, 'type' => 'traceroute', 'to' => $this->pick($targets)];
            }
        }
        usort($traffic, static fn(array $x, array $y) => $x['at'] <=> $y['at']);

        return $traffic;
    }

    /**
     * @param list<string> $hosts
     * @param array<string, true> $published уже опубликованные раздачи «сидбокс/файл»
     * @return list<array<string, mixed>>
     */
    private function heavyActivity(string $from, float $at, array $hosts, string $server, array &$published): array
    {
        return match ($this->rng->getInt(0, 3)) {
            0 => [['at' => $at, 'from' => $from, 'type' => 'http', 'to' => $server, 'path' => '/bytes/' . $this->rng->getInt(10, 50) * 100_000]],
            1 => [['at' => $at, 'from' => $from, 'type' => 'video', 'to' => $server, 'duration' => $this->rng->getInt(8, 16)]],
            2 => [['at' => $at, 'from' => $from, 'type' => 'stream', 'to' => $server, 'duration' => $this->rng->getInt(5, 12)]],
            3 => $this->torrentSwarm($at, $hosts, $server, $published),
        };
    }

    /**
     * Торрент-раздача: сидбокс публикует файл, 2–4 пира подключаются с разносом во времени
     * и качают как с сидбокса, так и друг у друга.
     *
     * @param list<string> $hosts
     * @param array<string, true> $published
     * @return list<array<string, mixed>>
     */
    private function torrentSwarm(float $at, array $hosts, string $seedbox, array &$published): array
    {
        $file = $this->pick(self::TORRENT_FILES);
        $name = $file;
        for ($n = 2; isset($published["$seedbox/$name"]); $n++) {
            $name = preg_replace('/(\.\w+)$/', "-$n$1", $file);
        }
        $published["$seedbox/$name"] = true;
        $size = $this->rng->getInt(1_000, 3_000) * 1_000;
        $peers = array_slice($this->rng->shuffleArray(array_values(array_diff($hosts, [$seedbox]))), 0, $this->rng->getInt(2, 4));
        $actions = [];
        foreach ($peers as $peer) {
            $actions[] = ['at' => round($at, 2), 'from' => $peer, 'type' => 'torrent', 'to' => $seedbox, 'file' => $name, 'size' => $size];
            $at += $this->uniform(0.2, 1.5, 2);
        }

        return $actions;
    }

    /** @return array<string, mixed> */
    private function link(string $a, ?string $aIp, string $b, ?string $bIp, string $medium, float $delayMs, float $noise): array
    {
        $link = ['a' => $a];
        if ($aIp !== null) {
            $link['a_ip'] = $aIp;
        }
        $link['b'] = $b;
        if ($bIp !== null) {
            $link['b_ip'] = $bIp;
        }
        $ber = $noise * $this->rng->getFloat(0.1, 1.0) / ($medium === 'fiber' ? 100 : 1);

        return $link + ['medium' => $medium, 'delay_ms' => $delayMs, 'noise' => (float) sprintf('%.2g', $ber)];
    }

    private function uniform(float $min, float $max, int $decimals): float
    {
        return round($this->rng->getFloat($min, $max), $decimals);
    }

    /**
     * @template T
     * @param list<T> $items
     * @return T
     */
    private function pick(array $items): mixed
    {
        return $items[$this->rng->getInt(0, count($items) - 1)];
    }
}
