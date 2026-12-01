<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Oleg\NetworkEmulator\App\CdnEdge;
use Oleg\NetworkEmulator\App\DhcpClient;
use Oleg\NetworkEmulator\App\DhcpRelay;
use Oleg\NetworkEmulator\App\DhcpServer;
use Oleg\NetworkEmulator\App\DnsResolver;
use Oleg\NetworkEmulator\App\DnsServer;
use Oleg\NetworkEmulator\App\Http3Server;
use Oleg\NetworkEmulator\App\HttpClient;
use Oleg\NetworkEmulator\App\HttpServer;
use Oleg\NetworkEmulator\App\HttpsServer;
use Oleg\NetworkEmulator\App\LoadBalancer;
use Oleg\NetworkEmulator\App\SipPhone;
use Oleg\NetworkEmulator\App\StreamServer;
use Oleg\NetworkEmulator\App\TorrentClient;
use Oleg\NetworkEmulator\App\WebContent;
use Oleg\NetworkEmulator\Net\DhcpSnooping;
use Oleg\NetworkEmulator\Net\EthSwitch;
use Oleg\NetworkEmulator\Net\Firewall;
use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Link;
use Oleg\NetworkEmulator\Net\Nat;
use Oleg\NetworkEmulator\Net\Node;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Net\RadioChannel;
use Oleg\NetworkEmulator\Net\Routing;
use Oleg\NetworkEmulator\Net\Rstp;
use Oleg\NetworkEmulator\Net\TcpSettings;
use Oleg\NetworkEmulator\Net\Tunnel;
use Oleg\NetworkEmulator\Proto\Ip;
use Oleg\NetworkEmulator\Proto\Ip6;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Mac;
use Oleg\NetworkEmulator\Routing\Bgp;
use Oleg\NetworkEmulator\Routing\Ospf;
use Oleg\NetworkEmulator\Routing\Pim;
use Oleg\NetworkEmulator\Routing\Rip;

/** Проверяет JSON-описание сети и собирает из него модель. */
final class NetworkLoader
{
    /** Имя узла — DNS-метка в нижнем регистре, начинается с буквы. */
    private const NAME = '/^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/';
    private const NODE_TYPES = ['host', 'router', 'switch'];
    private const SERVICES = ['dns', 'resolver', 'http', 'https', 'stream', 'torrent', 'dhcp', 'sip', 'lb', 'cdn'];
    /** Доменное имя: метки через точку. */
    private const DOMAIN = '/^[a-z]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z]([a-z0-9-]{0,61}[a-z0-9])?)*$/';
    private const ROUTING = ['rip', 'ospf', 'bgp', 'pim'];
    /** Поля действий сверх at/from/type/to: тип → поле → значение по умолчанию (null — обязательное поле). */
    private const TRAFFIC = [
        'ping' => ['count' => 4, 'ipv6' => false, 'size' => 56],
        'traceroute' => ['ipv6' => false],
        'http' => ['path' => '/', 'version' => '1.1'],
        'video' => ['duration' => 10, 'version' => '1.1'],
        'stream' => ['duration' => 10],
        'torrent' => ['file' => null, 'size' => null, 'dht' => false, 'corrupt' => false],
        'multicast' => ['duration' => 10],
        'iptv' => ['duration' => 10],
        'call' => ['duration' => 10],
    ];
    private const EVENTS = ['link_down', 'link_up', 'link_change', 'node_down', 'node_up'];
    private const FILE_NAME = '/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/';
    /** Наибольшая скорость канала, Мбит/с (100 Гбит/с), и наименьшая — 1 кбит/с. */
    private const MAX_BANDWIDTH_MBPS = 100_000;
    private const MIN_BANDWIDTH_MBPS = 0.001;
    private const MAX_TORRENT_SIZE = 64_000_000;

    /** @var array<string, Node> */
    private array $nodes = [];
    /** @var array<string, string> IP → где назначен (для сообщений об ошибках) */
    private array $addresses = [];
    private int $macCounter = 0;
    /** @var list<array{0: EthSwitch, 1: EthSwitch, 2: string}> каналы между коммутаторами */
    private array $switchLinks = [];
    /** @var array<string, string> система непересекающихся множеств коммутаторов */
    private array $switchRoot = [];
    /** @var array<string, int> «сидбокс/файл» → размер опубликованной раздачи */
    private array $torrents = [];
    /** @var list<Link> */
    private array $links = [];
    /** @var array<string, array<string, mixed>> хост → настройки сервисов lb, cdn и geo-записей DNS */
    private array $serviceConfig = [];
    /** @var array<string, string> хост → его anycast-адрес */
    private array $anycastHosts = [];
    /** @var array<string, string> DNS-сервер → его зона ('' — корень) */
    private array $dnsZones = [];
    /** @var array<string, true> хосты, получающие адрес по DHCP */
    private array $dhcpHosts = [];
    /** @var array<string, list<array<string, mixed>>> DHCP-сервер → его пулы */
    private array $dhcpPools = [];
    /** @var array<string, array<string, mixed>> описания коммутаторов — RSTP настраивается после подключения каналов */
    private array $switches = [];
    /** @var bool в описании есть срок моделирования until */
    private bool $bounded = false;
    /** @var array<string, true> маршрутизаторы с маршрутами из описания: статика им не рассчитывается */
    private array $manual = [];
    /** @var array<string, string> хост → адрес, который он получит через SLAAC (для записей AAAA) */
    private array $slaacAddresses = [];
    /** @var array<string, array<string, mixed>> описания маршрутизаторов — протоколы настраиваются после подключения каналов */
    private array $routers = [];
    /** @var list<array{network: int, prefix: int, asn: int, maxLength: int}> ROA для проверки происхождения маршрутов BGP */
    private array $roas = [];

    private function __construct(private readonly Simulation $sim)
    {
    }

    public static function fromFile(string $path, Simulation $sim): Network
    {
        $json = @file_get_contents($path);
        if ($json === false) {
            throw new InvalidNetwork("не удалось прочитать файл $path");
        }
        try {
            $data = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new InvalidNetwork("$path: некорректный JSON: {$e->getMessage()}");
        }

        return (new self($sim))->build($data);
    }

    private function build(mixed $data): Network
    {
        $this->object($data, 'описание сети', ['nodes', 'links'], ['about', 'traffic', 'events', 'until', 'roa']);
        $about = array_key_exists('about', $data) ? $this->about($data['about']) : null;
        $this->bounded = array_key_exists('until', $data);
        $this->roas = $this->roas($data['roa'] ?? []);
        $hosts = $this->buildNodes($data['nodes']);
        $this->links = $this->buildLinks($data['links']);
        $this->configureSwitches();
        $this->configureHosts($hosts);
        $this->configureRouters();
        $routers = array_values(array_filter($this->nodes, static fn(Node $n) => $n->type === 'router'));
        // сети за NAT частные: снаружи маршрутов к ним нет
        $private = [];
        foreach ($routers as $router) {
            foreach ($router->nat === null ? [] : $router->ports as $port) {
                if ($port !== $router->nat->outside) {
                    $private[] = $port;
                }
            }
        }
        $static = array_filter($routers, fn(IpNode $r) => !isset($this->manual[$r->name]) && array_filter($r->protocols, static fn($p) => $p->unicast()) === []);
        Routing::compute($routers, array_values($static), $private, $this->anycastAnnouncements());
        Routing::compute6($routers);
        $this->installServices();
        $until = array_key_exists('until', $data) ? $this->number($data['until'], 'until', 0.001, 1_000_000) : null;

        return new Network(
            $this->nodes,
            $this->links,
            $this->buildTraffic($data['traffic'] ?? []),
            $this->buildEvents($data['events'] ?? []),
            $until,
            $about,
        );
    }

    /**
     * "about": {"title": "…", "text": ["абзац", …], "watch": [{"at": 3.2, "text": "…", "filter": "arp"}, {"text": "…"}]}
     * filter — фильтр отображения Wireshark, который находит в дампе то, о чём говорит подсказка.
     *
     * @return array{title: string, text: list<string>, watch: list<array{at: ?float, text: string, filter: ?string}>}
     */
    private function about(mixed $spec): array
    {
        $this->object($spec, 'about', ['title'], ['text', 'watch']);
        $title = trim($this->string($spec['title'], 'about.title'));
        if ($title === '') {
            throw new InvalidNetwork('about.title: заголовок не может быть пустым');
        }
        $text = [];
        foreach ($this->list($spec['text'] ?? [], 'about.text') as $i => $paragraph) {
            $text[] = $this->string($paragraph, "about.text[$i]");
        }
        $watch = [];
        foreach ($this->list($spec['watch'] ?? [], 'about.watch') as $i => $item) {
            $this->object($item, "about.watch[$i]", ['text'], ['at', 'filter']);
            $watch[] = [
                'at' => array_key_exists('at', $item) ? $this->number($item['at'], "about.watch[$i].at", 0, 1_000_000) : null,
                'text' => $this->string($item['text'], "about.watch[$i].text"),
                'filter' => array_key_exists('filter', $item) ? $this->pattern($item['filter'], "about.watch[$i].filter", '/^[\x20-\x7e]{1,500}$/', 'фильтр Wireshark одной строкой') : null,
            ];
        }

        return ['title' => $title, 'text' => $text, 'watch' => $watch];
    }

    /** @return array<string, array<string, mixed>> описания хостов по имени — настраиваются после подключения каналов */
    private function buildNodes(mixed $specs): array
    {
        $hosts = [];
        foreach ($this->list($specs, 'nodes') as $i => $spec) {
            $path = "nodes[$i]";
            $this->object($spec, $path, ['name', 'type'], ['gateway', 'dns', 'services', 'ipv6', 'dhcp', 'dhcp_pools', 'routing', 'asn', 'announce', 'nat', 'firewall', 'dhcp_relay', 'urpf', 'bgp_import', 'rov', 'igmp_snooping', 'routes', 'stp', 'stp_priority', 'tcp', 'dhcp_snooping', 'arp_inspection', 'domain', 'zone', 'backends', 'balance', 'origin', 'geo', 'anycast']);
            $name = $this->string($spec['name'], "$path.name");
            if (!preg_match(self::NAME, $name)) {
                throw new InvalidNetwork("$path.name: «{$name}» — имя должно быть DNS-меткой: строчные латинские буквы, цифры и дефис, начинается с буквы");
            }
            if (isset($this->nodes[$name])) {
                throw new InvalidNetwork("$path.name: узел «{$name}» уже объявлен");
            }
            $type = $this->enum($spec['type'], "$path.type", self::NODE_TYPES);
            foreach (['routing', 'asn', 'announce', 'nat', 'firewall', 'dhcp_relay', 'routes', 'urpf', 'bgp_import', 'rov'] as $field) {
                if ($type !== 'router' && array_key_exists($field, $spec)) {
                    throw new InvalidNetwork("$path.$field: поле допустимо только для router");
                }
            }
            if ($type !== 'host') {
                foreach (['gateway', 'dns', 'services', 'ipv6', 'dhcp', 'dhcp_pools', 'backends', 'balance', 'origin', 'geo', 'anycast'] as $field) {
                    if (array_key_exists($field, $spec)) {
                        throw new InvalidNetwork("$path.$field: поле допустимо только для host");
                    }
                }
            } elseif (array_key_exists('dhcp', $spec) && $this->boolean($spec['dhcp'], "$path.dhcp")) {
                foreach (['gateway', 'ipv6'] as $field) {
                    if (array_key_exists($field, $spec)) {
                        throw new InvalidNetwork("$path.$field: хост с DHCP получает адрес, шлюз и DNS от сервера — поле «{$field}» не нужно");
                    }
                }
                $this->dhcpHosts[$name] = true;
            } elseif (!array_key_exists('gateway', $spec)) {
                throw new InvalidNetwork("$path: у хоста должно быть поле «gateway» (или \"dhcp\": true)");
            }
            foreach (['igmp_snooping', 'stp', 'stp_priority', 'dhcp_snooping', 'arp_inspection'] as $field) {
                if ($type !== 'switch' && array_key_exists($field, $spec)) {
                    throw new InvalidNetwork("$path.$field: поле допустимо только для switch");
                }
            }
            if ($type === 'switch') {
                $this->switches[$name] = $spec + ['path' => $path];
            }
            $this->nodes[$name] = $type === 'switch'
                ? new EthSwitch($name, $this->sim, array_key_exists('igmp_snooping', $spec) && $this->boolean($spec['igmp_snooping'], "$path.igmp_snooping"))
                : new IpNode($name, $type, $this->sim);
            if (array_key_exists('domain', $spec)) {
                if ($type === 'switch') {
                    throw new InvalidNetwork("$path.domain: у коммутатора нет имени в DNS");
                }
                $this->nodes[$name]->domain = $this->pattern($spec['domain'], "$path.domain", self::DOMAIN, 'домен вида corp.example');
            }
            if (array_key_exists('zone', $spec)) {
                if ($type !== 'host') {
                    throw new InvalidNetwork("$path.zone: зону обслуживает хост с сервисом dns");
                }
                $zone = $spec['zone'] === '.' ? '' : $this->pattern($spec['zone'], "$path.zone", self::DOMAIN, 'зона вида corp.example или «.» для корня');
                $this->dnsZones[$name] = $zone;
            }
            if (array_key_exists('tcp', $spec)) {
                if ($type === 'switch') {
                    throw new InvalidNetwork("$path.tcp: у коммутатора нет стека TCP");
                }
                $this->nodes[$name]->tcp = $this->tcpSettings($spec['tcp'], "$path.tcp");
            }
            if ($type === 'host') {
                $hosts[$name] = $spec + ['path' => $path];
            }
            if ($type === 'router') {
                $this->routers[$name] = $spec + ['path' => $path];
            }
        }

        return $hosts;
    }

    /** @return list<Link> */
    private function buildLinks(mixed $specs): array
    {
        $links = [];
        $tunnels = [];
        foreach ($this->list($specs, 'links') as $i => $spec) {
            $path = "links[$i]";
            if (is_array($spec) && in_array($spec['medium'] ?? null, ['gre', 'ipsec'], true)) {
                $links[] = $this->tunnelLink($spec, $path);
                $tunnels[] = [$i, $spec, $path];
                continue;
            }
            $this->object($spec, $path, ['a', 'b', 'medium', 'delay_ms', 'noise'], ['a_ip', 'b_ip', 'a_ip6', 'b_ip6', 'bandwidth_mbps', 'jitter_ms', 'burst', 'queue', 'queue_limit', 'mtu', 'vlan', 'vlans']);
            $a = $this->node($spec['a'], "$path.a");
            $b = $this->node($spec['b'], "$path.b");
            if ($a === $b) {
                throw new InvalidNetwork("$path: канал соединяет узел «{$a->name}» сам с собой");
            }
            $medium = $this->enum($spec['medium'], "$path.medium", [...array_keys(Link::BANDWIDTH), 'gre', 'ipsec']);
            $delay = $this->number($spec['delay_ms'], "$path.delay_ms", 0, 10_000);
            $noise = $this->noise($spec['noise'], "$path.noise");
            $bandwidth = array_key_exists('bandwidth_mbps', $spec)
                ? $this->bandwidth($spec['bandwidth_mbps'], "$path.bandwidth_mbps")
                : [Link::BANDWIDTH[$medium], Link::BANDWIDTH[$medium]];
            $burst = null;
            if (array_key_exists('burst', $spec)) {
                $this->object($spec['burst'], "$path.burst", ['p', 'r', 'noise']);
                $burst = [
                    'p' => $this->number($spec['burst']['p'], "$path.burst.p", 0, 1),
                    'r' => $this->number($spec['burst']['r'], "$path.burst.r", 0, 1),
                    'noise' => $this->noise($spec['burst']['noise'], "$path.burst.noise"),
                ];
            }
            if ($medium === 'wireless') {
                foreach (['jitter_ms', 'queue'] as $field) {
                    if (array_key_exists($field, $spec) && !($field === 'queue' && $spec[$field] === 'droptail')) {
                        throw new InvalidNetwork("$path.$field: у беспроводного канала задержку и очередь определяет доступ к эфиру (CSMA/CA)");
                    }
                }
            }
            if ($a instanceof EthSwitch && $b instanceof EthSwitch) {
                $this->switchLinks[] = [$a, $b, $path];
            }
            $vlans = $this->linkVlans($spec, $a, $b, $path);
            $portA = $this->attachEnd($a, $spec['a_ip'] ?? null, "$path.a_ip", $vlans);
            $portB = $this->attachEnd($b, $spec['b_ip'] ?? null, "$path.b_ip", $vlans);
            foreach (['a' => $portA, 'b' => $portB] as $end => $port) {
                if (array_key_exists("{$end}_ip6", $spec)) {
                    $this->attach6($port, $spec["{$end}_ip6"], "$path.{$end}_ip6");
                }
            }
            $links[] = new Link(
                $this->sim,
                $portA,
                $portB,
                $medium,
                $delay / 1000,
                $noise,
                $bandwidth,
                array_key_exists('jitter_ms', $spec) ? $this->number($spec['jitter_ms'], "$path.jitter_ms", 0, 10_000) / 1000 : 0.0,
                $burst,
                array_key_exists('queue', $spec) ? $this->enum($spec['queue'], "$path.queue", Link::QUEUES) : 'droptail',
                array_key_exists('queue_limit', $spec) ? $this->integer($spec['queue_limit'], "$path.queue_limit", 1, 100_000) : Link::QUEUE_LIMIT,
                array_key_exists('mtu', $spec) ? $this->integer($spec['mtu'], "$path.mtu", 576, 9000) : Link::MTU,
            );
            if (end($links)->mtu < 1280 && ($portA->linkLocal !== null || $portB->linkLocal !== null)) {
                throw new InvalidNetwork("$path.mtu: канал с IPv6 требует MTU не меньше 1280");
            }
        }
        // конечные точки туннелей — адреса физических портов, поэтому туннели настраиваются последними
        foreach ($tunnels as $n => [$i, $spec, $path]) {
            $this->tunnel($links[$i], $spec, $path, $n);
        }
        // беспроводные каналы с общим концом a — один эфир точки доступа a
        $channels = [];
        foreach ($links as $link) {
            if ($link->medium === 'wireless') {
                ($channels[$link->a->node->name] ??= new RadioChannel($this->sim))->attach($link);
            }
        }

        return $links;
    }

    private function attach(Node $node, mixed $cidr, string $path): Port
    {
        $mac = Mac::local(++$this->macCounter);
        if ($node instanceof EthSwitch) {
            if ($cidr !== null) {
                throw new InvalidNetwork("$path: у коммутатора «{$node->name}» нет IP-адресов");
            }

            return $node->addPort($mac);
        }
        if ($node->type === 'host' && $node->ports !== []) {
            throw new InvalidNetwork("$path: хост «{$node->name}» подключается ровно одним каналом");
        }
        if (isset($this->dhcpHosts[$node->name])) {
            if ($cidr !== null) {
                throw new InvalidNetwork("$path: хост «{$node->name}» получает адрес по DHCP — адрес в канале не указывается");
            }

            return $node->addPort($mac);
        }
        if ($cidr === null) {
            throw new InvalidNetwork("$path: для узла «{$node->name}» нужен IP-адрес вида 10.0.0.1/24");
        }
        [$ip, $prefix] = $this->cidr($cidr, $path);

        return $node->addPort($mac, $ip, $prefix);
    }

    /** @return array{0: string, 1: int} адрес узла IPv4 и префикс; адрес запоминается как занятый */
    private function cidr(mixed $value, string $path): array
    {
        $cidr = $this->string($value, $path);
        if (!preg_match('~^([\d.]+)/(\d{1,2})$~', $cidr, $m) || !Ip::isValid($m[1]) || (int) $m[2] < 1 || (int) $m[2] > 30) {
            throw new InvalidNetwork("$path: «{$cidr}» — ожидается IPv4-адрес с префиксом /1…/30");
        }
        [, $ip, $prefix] = $m;
        $prefix = (int) $prefix;
        $host = ip2long($ip) & ~Ip::mask($prefix) & 0xFFFFFFFF;
        if ($host === 0 || $host === (~Ip::mask($prefix) & 0xFFFFFFFF)) {
            throw new InvalidNetwork("$path: {$ip} — адрес сети или широковещательный адрес подсети /{$prefix}");
        }
        if (isset($this->addresses[$ip])) {
            throw new InvalidNetwork("$path: адрес {$ip} уже назначен ({$this->addresses[$ip]})");
        }
        $this->addresses[$ip] = $path;

        return [$ip, $prefix];
    }

    /**
     * VLAN канала: "vlan": 10 — порт доступа на стороне коммутатора, "vlans": [10, 20] — транк.
     *
     * @param array<string, mixed> $spec
     * @return array{access: int}|array{trunk: list<int>}|null
     */
    private function linkVlans(array $spec, Node $a, Node $b, string $path): ?array
    {
        if (array_key_exists('vlan', $spec) && array_key_exists('vlans', $spec)) {
            throw new InvalidNetwork("$path: укажите либо vlan (порт доступа), либо vlans (транк)");
        }
        if (!array_key_exists('vlan', $spec) && !array_key_exists('vlans', $spec)) {
            return null;
        }
        if (!$a instanceof EthSwitch && !$b instanceof EthSwitch) {
            throw new InvalidNetwork("$path: VLAN настраиваются на портах коммутатора, а в этом канале коммутатора нет");
        }
        if (array_key_exists('vlan', $spec)) {
            return ['access' => $this->integer($spec['vlan'], "$path.vlan", 1, 4094)];
        }
        $vlans = [];
        foreach ($this->list($spec['vlans'], "$path.vlans") as $j => $vlan) {
            $vlans[] = $this->integer($vlan, "$path.vlans[$j]", 1, 4094);
        }
        if ($vlans === [] || count(array_unique($vlans)) !== count($vlans)) {
            throw new InvalidNetwork("$path.vlans: нужен непустой список разных VLAN");
        }
        foreach ([$a, $b] as $end) {
            if ($end->type === 'host') {
                throw new InvalidNetwork("$path.vlans: транк ведёт к коммутатору или маршрутизатору, а «{$end->name}» — хост");
            }
        }

        return ['trunk' => $vlans];
    }

    /**
     * Конец канала: порт коммутатора получает режим VLAN, маршрутизатор на транке — подинтерфейсы
     * по адресам вида {"10": "10.10.0.1/24", "20": "10.20.0.1/24"}.
     *
     * @param array{access: int}|array{trunk: list<int>}|null $vlans
     */
    private function attachEnd(Node $node, mixed $cidr, string $path, ?array $vlans): Port
    {
        if ($node instanceof EthSwitch) {
            $port = $this->attach($node, $cidr, $path);
            if ($vlans !== null) {
                $node->setVlan($port, $vlans);
            }

            return $port;
        }
        if (!isset($vlans['trunk'])) {
            return $this->attach($node, $cidr, $path);
        }
        if (!is_array($cidr) || array_is_list($cidr)) {
            throw new InvalidNetwork("$path: на транке адреса задаются по VLAN, например {\"10\": \"10.10.0.1/24\", \"20\": \"10.20.0.1/24\"}");
        }
        /** @var IpNode $node */
        $port = $node->addPort(Mac::local(++$this->macCounter));
        foreach ($cidr as $vlan => $address) {
            if (!in_array((int) $vlan, $vlans['trunk'], true) || (string) (int) $vlan !== (string) $vlan) {
                throw new InvalidNetwork("$path.$vlan: VLAN $vlan нет в списке vlans канала");
            }
            [$ip, $prefix] = $this->cidr($address, "$path.$vlan");
            $node->addSubinterface($port, (int) $vlan, $ip, $prefix);
        }

        return $port;
    }

    /** @param array<string, mixed> $spec */
    private function tunnelLink(array $spec, string $path): Link
    {
        $this->object($spec, $path, ['a', 'b', 'medium', 'a_ip', 'b_ip'], ['a_endpoint', 'b_endpoint', 'key', 'mtu']);
        $ports = [];
        foreach (['a', 'b'] as $end) {
            $node = $this->node($spec[$end], "$path.$end");
            if ($node->type !== 'router') {
                throw new InvalidNetwork("$path.$end: туннель соединяет маршрутизаторы, а «{$node->name}» — {$node->type}");
            }
            $ports[] = $this->attach($node, $spec["{$end}_ip"], "$path.{$end}_ip");
        }
        if ($ports[0]->node === $ports[1]->node) {
            throw new InvalidNetwork("$path: туннель соединяет узел «{$ports[0]->node->name}» сам с собой");
        }
        $mtu = array_key_exists('mtu', $spec) ? $this->integer($spec['mtu'], "$path.mtu", 576, 9000) : Tunnel::MTU[$spec['medium']];

        return new Link($this->sim, $ports[0], $ports[1], $spec['medium'], 0.0, 0.0, [1e9, 1e9], mtu: $mtu);
    }

    /** @param array<string, mixed> $spec */
    private function tunnel(Link $link, array $spec, string $path, int $index): void
    {
        $endpoints = [];
        foreach (['a' => $link->a, 'b' => $link->b] as $end => $port) {
            /** @var IpNode $router */
            $router = $port->node;
            if (array_key_exists("{$end}_endpoint", $spec)) {
                $endpoint = $this->ip($spec["{$end}_endpoint"], "$path.{$end}_endpoint");
                if (!$router->ownsAddress($endpoint)) {
                    throw new InvalidNetwork("$path.{$end}_endpoint: {$endpoint} — не адрес маршрутизатора {$router->name}");
                }
            } else {
                $physical = array_values(array_filter($router->ports, static fn(Port $p) => $p->link->tunnel === null && $p->link !== $link && $p->ip !== null));
                $endpoint = $physical[0]->ip ?? throw new InvalidNetwork("$path: у маршрутизатора {$router->name} нет физического порта для конца туннеля");
            }
            $endpoints[] = $endpoint;
        }
        $key = '';
        if ($spec['medium'] === 'ipsec') {
            $key = array_key_exists('key', $spec)
                ? hex2bin($this->pattern($spec['key'], "$path.key", '/^[0-9a-fA-F]{40}$/', '40 шестнадцатеричных цифр: 16 байт ключа AES-128 и 4 байта соли GCM'))
                : substr(hash('sha256', "network-emulator:{$link->name()}:$index", true), 0, 20);
        } elseif (array_key_exists('key', $spec)) {
            throw new InvalidNetwork("$path.key: ключ нужен только туннелю ipsec");
        }
        $link->tunnel = new Tunnel($link, $spec['medium'], $endpoints, $key, $index);
    }

    private function attach6(Port $port, mixed $cidr, string $path): void
    {
        if (!$port->node instanceof IpNode) {
            throw new InvalidNetwork("$path: у коммутатора «{$port->node->name}» нет IP-адресов");
        }
        $cidr = $this->string($cidr, $path);
        if (!preg_match('~^([0-9a-fA-F:]+)/(\d{1,3})$~', $cidr, $m) || !Ip6::isValid($m[1]) || (int) $m[2] < 1 || (int) $m[2] > 127) {
            throw new InvalidNetwork("$path: «{$cidr}» — ожидается IPv6-адрес с префиксом, например 2001:db8:1::1/64");
        }
        $ip = Ip6::normalize($m[1]);
        if (Ip6::isMulticast($ip) || Ip6::isLinkLocal($ip) || Ip6::network($ip, (int) $m[2]) === inet_pton($ip)) {
            throw new InvalidNetwork("$path: {$ip} — нужен глобальный адрес узла, а не групповой, link-local или адрес сети");
        }
        if (isset($this->addresses[$ip])) {
            throw new InvalidNetwork("$path: адрес {$ip} уже назначен ({$this->addresses[$ip]})");
        }
        $this->addresses[$ip] = $path;
        $port->node->v6->addStatic($port, $ip, (int) $m[2]);
    }

    /**
     * RSTP на коммутаторах со "stp": true. Петля из коммутаторов допустима, если RSTP работает
     * на всех коммутаторах петли; иначе это широковещательный шторм — его можно показать, только
     * ограничив моделирование сроком until.
     */
    private function configureSwitches(): void
    {
        foreach ($this->switches as $name => $spec) {
            $path = $spec['path'];
            /** @var EthSwitch $switch */
            $switch = $this->nodes[$name];
            if (array_key_exists('stp_priority', $spec) && !(array_key_exists('stp', $spec) && $spec['stp'] === true)) {
                throw new InvalidNetwork("$path.stp_priority: приоритет нужен только с \"stp\": true");
            }
            if (array_key_exists('stp', $spec) && $this->boolean($spec['stp'], "$path.stp") && $switch->ports !== []) {
                $priority = array_key_exists('stp_priority', $spec) ? $this->integer($spec['stp_priority'], "$path.stp_priority", 0, 61440) : 32768;
                if ($priority % 4096 !== 0) {
                    throw new InvalidNetwork("$path.stp_priority: приоритет моста кратен 4096 (0, 4096, … 61440)");
                }
                $switch->stp = new Rstp($switch, $priority);
            }
            $this->snooping($switch, $spec, $path);
        }
        foreach ($this->switchLinks as [$a, $b, $path]) {
            $rootA = $this->switchRoot($a->name);
            $rootB = $this->switchRoot($b->name);
            if ($rootA === $rootB && ($a->stp === null || $b->stp === null) && !$this->bounded) {
                throw new InvalidNetwork("$path: канал {$a->name}—{$b->name} замыкает петлю из коммутаторов без RSTP — это широковещательный шторм."
                    . ' Включите "stp": true на коммутаторах петли или задайте until, чтобы увидеть шторм');
            }
            $this->switchRoot[$rootA] = $rootB;
        }
    }

    /**
     * "dhcp_snooping": {"trusted": ["core"]} — ответы DHCP принимаются только из портов к этим соседям;
     * "arp_inspection": true — ARP с остальных портов сверяется с выданными по DHCP адресами.
     *
     * @param array<string, mixed> $spec
     */
    private function snooping(EthSwitch $switch, array $spec, string $path): void
    {
        $inspection = array_key_exists('arp_inspection', $spec) && $this->boolean($spec['arp_inspection'], "$path.arp_inspection");
        if (!array_key_exists('dhcp_snooping', $spec)) {
            if ($inspection) {
                throw new InvalidNetwork("$path.arp_inspection: проверке ARP нужна таблица привязок DHCP — включите dhcp_snooping");
            }

            return;
        }
        $this->object($spec['dhcp_snooping'], "$path.dhcp_snooping", ['trusted']);
        $trusted = [];
        foreach ($this->list($spec['dhcp_snooping']['trusted'], "$path.dhcp_snooping.trusted") as $j => $name) {
            $name = $this->string($name, "$path.dhcp_snooping.trusted[$j]");
            $ports = array_filter($switch->ports, static fn(Port $port) => $port->link->other($port)->node->name === $name);
            if ($ports === []) {
                throw new InvalidNetwork("$path.dhcp_snooping.trusted[$j]: «{$name}» не подключён к коммутатору {$switch->name}");
            }
            array_push($trusted, ...array_values($ports));
        }
        $switch->snooping = new DhcpSnooping($switch, $trusted, $inspection);
    }

    private function switchRoot(string $name): string
    {
        while (($this->switchRoot[$name] ?? $name) !== $name) {
            $name = $this->switchRoot[$name];
        }

        return $name;
    }

    /** @param array<string, array<string, mixed>> $hosts */
    private function configureHosts(array $hosts): void
    {
        foreach ($hosts as $name => $spec) {
            $path = $spec['path'];
            /** @var IpNode $host */
            $host = $this->nodes[$name];
            $port = $host->ports[0] ?? throw new InvalidNetwork("$path: хост «{$name}» не подключён ни к одному каналу");
            $this->configureServices($host, $spec, $path);
            if (isset($this->dhcpHosts[$name])) {
                if (array_key_exists('dns', $spec)) {
                    $host->dnsServer = $this->ip($spec['dns'], "$path.dns");
                }
                DhcpClient::install($host);
                continue;
            }

            $gateway = $this->ip($spec['gateway'], "$path.gateway");
            if (!Ip::inSubnet($gateway, Ip::network($port->ip, $port->prefix), $port->prefix) || $gateway === $port->ip) {
                throw new InvalidNetwork("$path.gateway: шлюз {$gateway} должен быть другим адресом подсети {$port->cidr()}");
            }
            $host->addRoute(0, 0, [['gateway' => $gateway, 'port' => $port]]);

            if (array_key_exists('dns', $spec)) {
                $host->dnsServer = $this->ip($spec['dns'], "$path.dns");
            }
            if (array_key_exists('ipv6', $spec) && $this->boolean($spec['ipv6'], "$path.ipv6")) {
                $this->slaac($host, $port, $gateway, "$path.ipv6");
            }
        }
    }

    /** @param array<string, mixed> $spec */
    private function configureServices(IpNode $host, array $spec, string $path): void
    {
        $fields = ['backends' => 'lb', 'balance' => 'lb', 'origin' => 'cdn', 'geo' => 'dns'];
        $services = $this->list($spec['services'] ?? [], "$path.services");
        foreach ($fields as $field => $service) {
            if (array_key_exists($field, $spec) && !in_array($service, $services, true)) {
                throw new InvalidNetwork("$path.$field: поле нужно хосту с сервисом $service");
            }
        }
        if (in_array('lb', $services, true)) {
            $backends = array_map(fn(mixed $b, int $j) => $this->string($b, "$path.backends[$j]"), $this->list($spec['backends'] ?? [], "$path.backends"), array_keys($this->list($spec['backends'] ?? [], "$path.backends")));
            if ($backends === []) {
                throw new InvalidNetwork("$path.backends: балансировщику нужен список серверов");
            }
            $this->serviceConfig[$host->name]['lb'] = [$backends, array_key_exists('balance', $spec) ? $this->enum($spec['balance'], "$path.balance", LoadBalancer::POLICIES) : 'round_robin'];
        }
        if (in_array('cdn', $services, true)) {
            $this->serviceConfig[$host->name]['cdn'] = $this->string($spec['origin'] ?? throw new InvalidNetwork("$path: узлу CDN нужен сервер-источник «origin»"), "$path.origin");
        }
        if (array_key_exists('geo', $spec)) {
            if (!is_array($spec['geo']) || array_is_list($spec['geo'])) {
                throw new InvalidNetwork("$path.geo: ожидается объект «имя → список узлов CDN»");
            }
            foreach ($spec['geo'] as $name => $edges) {
                foreach ($this->list($edges, "$path.geo.$name") as $j => $edge) {
                    $this->node($edge, "$path.geo.{$name}[$j]");
                }
                $this->serviceConfig[$host->name]['geo'][strtolower((string) $name)] = $edges;
            }
        }
        if (array_key_exists('anycast', $spec)) {
            $address = $this->ip($spec['anycast'], "$path.anycast");
            $host->addAddress($address);
            $this->anycastHosts[$host->name] = $address;
        }
        foreach ($this->list($spec['services'] ?? [], "$path.services") as $j => $service) {
            $service = $this->enum($service, "$path.services[$j]", self::SERVICES);
            if (in_array($service, $host->services, true)) {
                throw new InvalidNetwork("$path.services[$j]: сервис «{$service}» указан дважды");
            }
            $host->services[] = $service;
        }
        $dhcp = in_array('dhcp', $host->services, true);
        if ($dhcp !== array_key_exists('dhcp_pools', $spec)) {
            throw new InvalidNetwork($dhcp ? "$path: DHCP-серверу нужно поле «dhcp_pools»" : "$path.dhcp_pools: пулы нужны только хосту с сервисом dhcp");
        }
        if (isset($this->dhcpHosts[$host->name]) && $dhcp) {
            throw new InvalidNetwork("$path: DHCP-сервер должен иметь статический адрес");
        }
        foreach ($dhcp ? $this->list($spec['dhcp_pools'], "$path.dhcp_pools") : [] as $j => $pool) {
            $at = "$path.dhcp_pools[$j]";
            $this->object($pool, $at, ['network', 'range', 'gateway'], ['dns', 'lease']);
            [$network, $prefix] = $this->prefix($pool['network'], "$at.network");
            $range = $this->list($pool['range'], "$at.range");
            if (count($range) !== 2) {
                throw new InvalidNetwork("$at.range: ожидается пара адресов [первый, последний]");
            }
            [$first, $last] = [ip2long($this->ip($range[0], "$at.range[0]")), ip2long($this->ip($range[1], "$at.range[1]"))];
            $gateway = $this->ip($pool['gateway'], "$at.gateway");
            foreach ([$first, $last, ip2long($gateway)] as $address) {
                if (($address & Ip::mask($prefix)) !== $network) {
                    throw new InvalidNetwork("$at: адрес " . long2ip($address) . ' вне сети ' . long2ip($network) . "/$prefix");
                }
            }
            if ($first > $last) {
                throw new InvalidNetwork("$at.range: первый адрес больше последнего");
            }
            $this->dhcpPools[$host->name][] = [
                'network' => $network, 'prefix' => $prefix, 'first' => $first, 'last' => $last, 'gateway' => $gateway,
                'dns' => array_key_exists('dns', $pool) ? $this->ip($pool['dns'], "$at.dns") : null,
                'lease' => array_key_exists('lease', $pool) ? $this->integer($pool['lease'], "$at.lease", 10, 86_400 * 30) : 3600,
            ];
        }
    }

    /** SLAAC: адрес хоста заранее известен — префикс маршрутизатора-шлюза и MAC хоста. */
    private function slaac(IpNode $host, Port $port, string $gateway, string $path): void
    {
        foreach ($this->nodes as $node) {
            foreach ($node instanceof IpNode && $node->type === 'router' ? $node->ports : [] as $routerPort) {
                if ($routerPort->ip === $gateway) {
                    $prefix = $routerPort->ip6[0] ?? null;
                    if ($prefix === null || $prefix['prefix'] !== 64) {
                        throw new InvalidNetwork("$path: SLAAC нужен префикс /64 на порту шлюза {$gateway} (поле a_ip6 или b_ip6 канала маршрутизатора {$node->name})");
                    }
                    $host->v6->useSlaac($port);
                    $this->slaacAddresses[$host->name] = Ip6::eui64($prefix['address'], $port->mac);

                    return;
                }
            }
        }
        throw new InvalidNetwork("$path: шлюз {$gateway} — не адрес маршрутизатора, IPv6 через SLAAC получить не у кого");
    }

    private function configureRouters(): void
    {
        /** @var list<array{bgp: Bgp, router: IpNode}> $speakers */
        $speakers = [];
        foreach ($this->routers as $name => $spec) {
            $path = $spec['path'];
            /** @var IpNode $router */
            $router = $this->nodes[$name];
            $protocols = [];
            foreach ($this->list($spec['routing'] ?? [], "$path.routing") as $j => $protocol) {
                $protocol = $this->enum($protocol, "$path.routing[$j]", self::ROUTING);
                if (in_array($protocol, $protocols, true)) {
                    throw new InvalidNetwork("$path.routing[$j]: протокол «{$protocol}» указан дважды");
                }
                $protocols[] = $protocol;
            }
            if ($protocols !== [] && $router->ports === []) {
                throw new InvalidNetwork("$path: маршрутизатор «{$name}» не подключён ни к одному каналу");
            }
            $bgp = in_array('bgp', $protocols, true);
            foreach (['asn', 'announce', 'bgp_import', 'rov'] as $field) {
                if (!$bgp && array_key_exists($field, $spec)) {
                    throw new InvalidNetwork("$path.$field: поле используется только с протоколом bgp в routing");
                }
            }
            if ($bgp && !array_key_exists('asn', $spec)) {
                throw new InvalidNetwork("$path: для BGP нужен номер автономной системы «asn»");
            }
            if (array_key_exists('nat', $spec)) {
                $router->nat = $this->nat($router, $spec['nat'], "$path.nat");
            }
            foreach ($this->list($spec['routes'] ?? [], "$path.routes") as $j => $route) {
                $this->manualRoute($router, $route, "$path.routes[$j]");
            }
            if (array_key_exists('routes', $spec)) {
                $this->manual[$name] = true;
            }
            if (array_key_exists('dhcp_relay', $spec)) {
                DhcpRelay::install($router, $this->ip($spec['dhcp_relay'], "$path.dhcp_relay"));
            }
            if (array_key_exists('firewall', $spec)) {
                $router->firewall = $this->firewall($router, $spec['firewall'], "$path.firewall");
            }
            foreach ($this->list($spec['urpf'] ?? [], "$path.urpf") as $j => $neighbor) {
                $router->checkSource($this->neighborPort($router, $neighbor, "$path.urpf[$j]"));
            }
            $announce = [];
            foreach ($this->list($spec['announce'] ?? [], "$path.announce") as $j => $cidr) {
                $announce[] = $this->prefix($cidr, "$path.announce[$j]");
            }
            foreach ($protocols as $protocol) {
                $router->protocols[] = match ($protocol) {
                    'rip' => new Rip($router),
                    'ospf' => new Ospf($router),
                    'pim' => new Pim($router),
                    'bgp' => ($speakers[] = ['bgp' => $this->bgp($router, $spec, $announce, $path), 'router' => $router])['bgp'],
                };
            }
        }
        $this->peerBgp($speakers);
    }

    /**
     * BGP с защитой приёма: "bgp_import": {"rogue": ["10.66.0.0/24"]} — от соседа rogue только
     * префиксы внутри перечисленных; "rov": true — проверка происхождения по ROA из поля roa.
     *
     * @param array<string, mixed> $spec
     * @param list<array{0: int, 1: int}> $announce
     */
    private function bgp(IpNode $router, array $spec, array $announce, string $path): Bgp
    {
        $bgp = new Bgp($router, $this->integer($spec['asn'], "$path.asn", 1, 65535), $announce);
        if (array_key_exists('bgp_import', $spec)) {
            if (!is_array($spec['bgp_import']) || array_is_list($spec['bgp_import'])) {
                throw new InvalidNetwork("$path.bgp_import: ожидается объект «сосед → список разрешённых префиксов»");
            }
            foreach ($spec['bgp_import'] as $neighbor => $prefixes) {
                $at = "$path.bgp_import.$neighbor";
                $port = $this->neighborPort($router, (string) $neighbor, $at);
                if ($port->link->other($port)->node->type !== 'router') {
                    throw new InvalidNetwork("$at: фильтр префиксов ставится на сессию eBGP с маршрутизатором");
                }
                $allowed = [];
                foreach ($this->list($prefixes, $at) as $j => $cidr) {
                    $allowed[] = $this->prefix($cidr, "{$at}[$j]");
                }
                $bgp->filterImports($port, $allowed);
            }
        }
        if (array_key_exists('rov', $spec) && $this->boolean($spec['rov'], "$path.rov")) {
            $bgp->validateOrigins($this->roas);
        }

        return $bgp;
    }

    /**
     * "roa": [{"prefix": "10.3.0.0/24", "asn": 65003, "max_length": 24}] — записи RPKI: какая AS
     * вправе объявлять префикс и до какой длины его можно дробить.
     *
     * @return list<array{network: int, prefix: int, asn: int, maxLength: int}>
     */
    private function roas(mixed $specs): array
    {
        $roas = [];
        foreach ($this->list($specs, 'roa') as $i => $spec) {
            $path = "roa[$i]";
            $this->object($spec, $path, ['prefix', 'asn'], ['max_length']);
            [$network, $prefix] = $this->prefix($spec['prefix'], "$path.prefix");
            $roas[] = [
                'network' => $network,
                'prefix' => $prefix,
                'asn' => $this->integer($spec['asn'], "$path.asn", 1, 65535),
                'maxLength' => array_key_exists('max_length', $spec) ? $this->integer($spec['max_length'], "$path.max_length", $prefix, 32) : $prefix,
            ];
        }

        return $roas;
    }

    /** Статический маршрут из описания: {"to": "10.2.0.0/24", "via": "192.168.100.2"} или "via": "null0". */
    private function manualRoute(IpNode $router, mixed $spec, string $path): void
    {
        $this->object($spec, $path, ['to', 'via']);
        [$network, $prefix] = $this->prefix($spec['to'], "$path.to");
        $via = $this->string($spec['via'], "$path.via");
        if ($via === 'null0') {
            $router->addRoute($network, $prefix, []);

            return;
        }
        $via = $this->ip($via, "$path.via");
        foreach ($router->ports as $port) {
            if ($port->ip !== null && Ip::inSubnet($via, Ip::network($port->ip, $port->prefix), $port->prefix) && $via !== $port->ip) {
                $router->addRoute($network, $prefix, [['gateway' => $via, 'port' => $port]]);

                return;
            }
        }
        throw new InvalidNetwork("$path.via: шлюз {$via} не в подключённой сети маршрутизатора {$router->name}");
    }

    private function nat(IpNode $router, mixed $spec, string $path): Nat
    {
        $this->object($spec, $path, ['outside'], ['forward']);
        $outside = $this->neighborPort($router, $spec['outside'], "$path.outside");
        $forwards = [];
        foreach ($this->list($spec['forward'] ?? [], "$path.forward") as $j => $forward) {
            $at = "$path.forward[$j]";
            $this->object($forward, $at, ['protocol', 'port', 'to']);
            $to = $this->string($forward['to'], "$at.to");
            if (!preg_match('/^([\d.]+):(\d{1,5})$/', $to, $m) || !Ip::isValid($m[1]) || (int) $m[2] < 1 || (int) $m[2] > 65535) {
                throw new InvalidNetwork("$at.to: «{$to}» — ожидается внутренний адрес и порт, например 192.168.1.10:80");
            }
            $forwards[] = [
                'protocol' => $this->enum($forward['protocol'], "$at.protocol", ['tcp', 'udp']) === 'tcp' ? Ipv4::TCP : Ipv4::UDP,
                'port' => $this->integer($forward['port'], "$at.port", 1, 65535),
                'ip' => $m[1],
                'toPort' => (int) $m[2],
            ];
        }

        return new Nat($router, $outside, $forwards);
    }

    private function firewall(IpNode $router, mixed $spec, string $path): Firewall
    {
        $this->object($spec, $path, ['rules'], ['default']);
        $rules = [];
        foreach ($this->list($spec['rules'], "$path.rules") as $j => $rule) {
            $at = "$path.rules[$j]";
            $this->object($rule, $at, ['action'], ['protocol', 'src', 'dst', 'port', 'icmp', 'in', 'out', 'state', 'limit']);
            $parsed = [
                'action' => $this->enum($rule['action'], "$at.action", Firewall::ACTIONS),
                'protocol' => isset($rule['protocol']) ? $this->enum($rule['protocol'], "$at.protocol", Firewall::PROTOCOLS) : null,
                'src' => isset($rule['src']) ? $this->anyPrefix($rule['src'], "$at.src") : null,
                'dst' => isset($rule['dst']) ? $this->anyPrefix($rule['dst'], "$at.dst") : null,
                'port' => isset($rule['port']) ? $this->integer($rule['port'], "$at.port", 1, 65535) : null,
                'icmp' => isset($rule['icmp']) ? $this->enum($rule['icmp'], "$at.icmp", Firewall::ICMP_TYPES) : null,
                'in' => isset($rule['in']) ? $this->neighborPort($router, $rule['in'], "$at.in") : null,
                'out' => isset($rule['out']) ? $this->neighborPort($router, $rule['out'], "$at.out") : null,
                'state' => isset($rule['state']) ? $this->enum($rule['state'], "$at.state", Firewall::STATES) : null,
                'limit' => isset($rule['limit']) ? $this->integer($rule['limit'], "$at.limit", 1, 100_000) : null,
            ];
            if ($parsed['port'] !== null && !in_array($parsed['protocol'], ['tcp', 'udp'], true)) {
                throw new InvalidNetwork("$at.port: порт проверяется только для protocol tcp или udp");
            }
            if ($parsed['icmp'] !== null && $parsed['protocol'] !== 'icmp') {
                throw new InvalidNetwork("$at.icmp: тип ICMP проверяется только для protocol icmp");
            }
            $text = [$parsed['action']];
            foreach (['protocol', 'icmp', 'state'] as $field) {
                if ($parsed[$field] !== null) {
                    $text[] = $parsed[$field];
                }
            }
            foreach (['src', 'dst'] as $field) {
                if ($parsed[$field] !== null) {
                    $text[] = "$field {$parsed[$field][0]}/{$parsed[$field][1]}";
                }
            }
            if ($parsed['port'] !== null) {
                $text[] = "порт {$parsed['port']}";
            }
            if ($parsed['limit'] !== null) {
                $text[] = "сверх {$parsed['limit']}/с с адреса";
            }
            foreach (['in' => 'из', 'out' => 'в'] as $field => $word) {
                if ($parsed[$field] !== null) {
                    $text[] = "$word {$rule[$field]}";
                }
            }
            $rules[] = $parsed + ['text' => implode(' ', $text)];
        }
        $default = array_key_exists('default', $spec) ? $this->enum($spec['default'], "$path.default", Firewall::ACTIONS) : 'accept';

        return new Firewall($router, $rules, $default);
    }

    /** Порт маршрутизатора к соседу с данным именем. */
    private function neighborPort(IpNode $router, mixed $name, string $path): Port
    {
        $name = $this->string($name, $path);
        $ports = array_values(array_filter($router->ports, static fn(Port $port) => $port->link->other($port)->node->name === $name));
        if (count($ports) !== 1) {
            throw new InvalidNetwork(sprintf(
                '%s: «%s» — %s',
                $path,
                $name,
                $ports === [] ? "не сосед маршрутизатора {$router->name}" : "с маршрутизатором {$router->name} соединён несколькими каналами",
            ));
        }

        return $ports[0];
    }

    /** @return array{0: string, 1: int} префикс IPv4 или IPv6 */
    private function anyPrefix(mixed $value, string $path): array
    {
        $cidr = $this->string($value, $path);
        if (preg_match('~^([0-9a-fA-F:]+)/(\d{1,3})$~', $cidr, $m) && Ip6::isValid($m[1]) && (int) $m[2] <= 128) {
            return [Ip6::normalize($m[1]), (int) $m[2]];
        }
        [$network, $prefix] = $this->prefix($cidr, $path);

        return [long2ip($network), $prefix];
    }

    /**
     * Сессии BGP: eBGP между соседями по общей подсети из разных AS, iBGP — все со всеми внутри AS.
     *
     * @param list<array{bgp: Bgp, router: IpNode}> $speakers
     */
    private function peerBgp(array $speakers): void
    {
        foreach ($speakers as $i => ['bgp' => $x, 'router' => $routerX]) {
            foreach ($speakers as $j => ['bgp' => $y, 'router' => $routerY]) {
                if ($i === $j) {
                    continue;
                }
                if ($x->asn === $y->asn) {
                    $x->addPeer($routerY->routerId(), $routerX->routerId(), $y->asn, null, $routerY->routerId());
                    continue;
                }
                foreach ($routerX->ports as $port) {
                    foreach ($routerY->ports as $peer) {
                        if ($port->link === $peer->link || ($port->prefix === $peer->prefix && Ip::network($port->ip, $port->prefix) === Ip::network($peer->ip, $peer->prefix))) {
                            $x->addPeer($peer->ip, $port->ip, $y->asn, $port, $routerY->routerId());
                            break 2;
                        }
                    }
                }
            }
        }
    }

    /** @return array{0: int, 1: int} сеть и длина префикса */
    private function prefix(mixed $value, string $path): array
    {
        $cidr = $this->string($value, $path);
        if (!preg_match('~^([\d.]+)/(\d{1,2})$~', $cidr, $m) || !Ip::isValid($m[1]) || (int) $m[2] > 32) {
            throw new InvalidNetwork("$path: «{$cidr}» — ожидается префикс вида 10.1.0.0/24");
        }
        $network = Ip::network($m[1], (int) $m[2]);
        if ($network !== ip2long($m[1])) {
            throw new InvalidNetwork("$path: в «{$cidr}» биты адреса за пределами префикса должны быть нулевыми: " . long2ip($network) . "/{$m[2]}");
        }

        return [$network, (int) $m[2]];
    }

    private function installServices(): void
    {
        [$flat, $zones, $delegations, $rootHints] = $this->dnsData();
        foreach ($this->nodes as $node) {
            if ($node instanceof IpNode) {
                foreach ($node->services as $service) {
                    match ($service) {
                        'dns' => isset($this->dnsZones[$node->name])
                            ? DnsServer::install($node, $this->dnsZones[$node->name], $zones[$this->dnsZones[$node->name]] ?? [], $delegations[$this->dnsZones[$node->name]] ?? [])
                            : DnsServer::install($node, null, $flat, [], isset($this->serviceConfig[$node->name]['geo']) ? $this->geo($this->serviceConfig[$node->name]['geo']) : null),
                        'resolver' => DnsResolver::install($node, $rootHints),
                        'sip' => SipPhone::install($node),
                        'lb' => LoadBalancer::install($node, ...$this->serviceConfig[$node->name]['lb']),
                        'cdn' => CdnEdge::install($node, $this->serviceConfig[$node->name]['cdn']),
                        'http' => HttpServer::listen($node, 80, WebContent::site($node->name)),
                        'https' => [HttpsServer::listen($node, WebContent::site($node->name)), Http3Server::listen($node, WebContent::site($node->name))],
                        'stream' => StreamServer::install($node),
                        'torrent' => TorrentClient::install($node),
                        'dhcp' => DhcpServer::install($node, $this->dhcpPools[$node->name]),
                    };
                }
            }
        }
    }

    /** @return list<array<string, mixed>> действия: at, from (IpNode), type, to и поля своего типа */
    private function buildTraffic(mixed $specs): array
    {
        $traffic = [];
        $optional = array_keys(array_merge(...array_values(self::TRAFFIC)));
        foreach ($this->list($specs, 'traffic') as $i => $spec) {
            $path = "traffic[$i]";
            $this->object($spec, $path, ['at', 'from', 'type', 'to'], $optional);
            $from = $this->node($spec['from'], "$path.from");
            if (!$from instanceof IpNode) {
                throw new InvalidNetwork("$path.from: источником трафика может быть только host или router");
            }
            $type = $this->enum($spec['type'], "$path.type", array_keys(self::TRAFFIC));
            $to = $this->string($spec['to'], "$path.to");
            if (!Ip::isValid($to) && !Ip6::isValid($to) && !preg_match(self::DOMAIN, $to)) {
                throw new InvalidNetwork("$path.to: «{$to}» — ожидается имя узла (можно полное, с доменом), IPv4- или IPv6-адрес");
            }
            $to = Ip6::isValid($to) ? Ip6::normalize($to) : $to;
            if (in_array($type, ['multicast', 'iptv'], true) && (!Ip::isValid($to) || !Ip::isMulticast($to) || str_starts_with($to, '224.0.0.'))) {
                throw new InvalidNetwork("$path.to: «{$to}» — нужен групповой адрес IPv4 вне 224.0.0.0/24, например 239.1.1.1");
            }
            $action = ['at' => $this->number($spec['at'], "$path.at", 0, 1_000_000), 'from' => $from, 'type' => $type, 'to' => $to];
            foreach (array_diff($optional, array_keys(self::TRAFFIC[$type])) as $field) {
                if (array_key_exists($field, $spec)) {
                    throw new InvalidNetwork("$path.$field: поле не используется в действии $type");
                }
            }
            foreach (self::TRAFFIC[$type] as $field => $default) {
                $value = $spec[$field] ?? $default ?? throw new InvalidNetwork("$path: нет обязательного поля «{$field}»");
                $action[$field] = match ($field) {
                    'count' => $this->integer($value, "$path.count", 1, 1000),
                    'ipv6' => $this->boolean($value, "$path.ipv6"),
                    'version' => $this->enum($value, "$path.version", HttpClient::VERSIONS),
                    'dht', 'corrupt' => $this->boolean($value, "$path.$field"),
                    'duration' => $this->integer($value, "$path.duration", 1, StreamServer::MAX_SECONDS),
                    // у ping — байт данных в запросе, у torrent — размер файла
                    'size' => $type === 'ping' ? $this->integer($value, "$path.size", 0, 65_000) : $this->integer($value, "$path.size", 1, self::MAX_TORRENT_SIZE),
                    'path' => $this->pattern($value, "$path.path", '~^/[\x21-\x7e]{0,1000}$~', 'путь, начинающийся с «/», без пробелов и управляющих символов'),
                    'file' => $this->pattern($value, "$path.file", self::FILE_NAME, 'имя файла из латинских букв, цифр, точек, дефисов и подчёркиваний'),
                };
            }
            if ($type === 'torrent') {
                $this->publishTorrent($action, $path);
            }
            $traffic[] = $action;
        }

        return $traffic;
    }

    /** @return list<array{at: float, type: string, link: ?Link, node: ?Node, changes: array<string, mixed>}> */
    private function buildEvents(mixed $specs): array
    {
        $events = [];
        foreach ($this->list($specs, 'events') as $i => $spec) {
            $path = "events[$i]";
            $this->object($spec, $path, ['at', 'type'], ['link', 'node', 'delay_ms', 'jitter_ms', 'noise', 'bandwidth_mbps']);
            $at = $this->number($spec['at'], "$path.at", 0, 1_000_000);
            $type = $this->enum($spec['type'], "$path.type", self::EVENTS);
            $target = str_starts_with($type, 'node_') ? 'node' : 'link';
            foreach (['link', 'node', 'delay_ms', 'jitter_ms', 'noise', 'bandwidth_mbps'] as $field) {
                $allowed = $field === $target || ($type === 'link_change' && !in_array($field, ['link', 'node'], true));
                if (array_key_exists($field, $spec) && !$allowed) {
                    throw new InvalidNetwork("$path.$field: поле не используется в событии $type");
                }
            }
            if (!array_key_exists($target, $spec)) {
                throw new InvalidNetwork("$path: нет обязательного поля «{$target}»");
            }
            $changes = [];
            if ($type === 'link_change') {
                $changes = array_filter([
                    'delay' => array_key_exists('delay_ms', $spec) ? $this->number($spec['delay_ms'], "$path.delay_ms", 0, 10_000) / 1000 : null,
                    'jitter' => array_key_exists('jitter_ms', $spec) ? $this->number($spec['jitter_ms'], "$path.jitter_ms", 0, 10_000) / 1000 : null,
                    'noise' => array_key_exists('noise', $spec) ? $this->noise($spec['noise'], "$path.noise") : null,
                    'bandwidth' => array_key_exists('bandwidth_mbps', $spec) ? $this->bandwidth($spec['bandwidth_mbps'], "$path.bandwidth_mbps") : null,
                ], static fn($value) => $value !== null);
                if ($changes === []) {
                    throw new InvalidNetwork("$path: событие link_change должно менять хотя бы одно из полей delay_ms, jitter_ms, noise, bandwidth_mbps");
                }
            }
            $events[] = [
                'at' => $at,
                'type' => $type,
                'link' => $target === 'link' ? $this->linkRef($spec['link'], "$path.link") : null,
                'node' => $target === 'node' ? $this->node($spec['node'], "$path.node") : null,
                'changes' => $changes,
            ];
        }
        usort($events, static fn(array $x, array $y) => $x['at'] <=> $y['at']);

        return $events;
    }

    /** Канал по номеру в links или по паре узлов ["r1", "r2"]. */
    private function linkRef(mixed $value, string $path): Link
    {
        if (is_int($value)) {
            return $this->links[$value] ?? throw new InvalidNetwork("$path: канала с номером $value нет (всего каналов: " . count($this->links) . ')');
        }
        if (!is_array($value) || !array_is_list($value) || count($value) !== 2) {
            throw new InvalidNetwork("$path: ожидается номер канала в links или пара узлов, например [\"r1\", \"r2\"]");
        }
        $ends = [$this->node($value[0], "{$path}[0]"), $this->node($value[1], "{$path}[1]")];
        $found = array_values(array_filter(
            $this->links,
            static fn(Link $link) => in_array([$link->a->node, $link->b->node], [$ends, array_reverse($ends)], true),
        ));
        if (count($found) !== 1) {
            throw new InvalidNetwork(sprintf(
                '%s: %s — укажите канал номером в links',
                $path,
                $found === [] ? "узлы {$ends[0]->name} и {$ends[1]->name} не соединены каналом" : "между {$ends[0]->name} и {$ends[1]->name} несколько каналов",
            ));
        }

        return $found[0];
    }

    /** @return list<array{address: string, router: IpNode, port: Port, host: string}> anycast-адрес объявляет шлюз каждого хоста */
    private function anycastAnnouncements(): array
    {
        $announcements = [];
        foreach ($this->anycastHosts as $name => $address) {
            $host = $this->nodes[$name];
            $default = array_values(array_filter($host->routes(), static fn(array $r) => $r['prefix'] === 0))[0] ?? null;
            $gateway = $default['hops'][0]['gateway'] ?? null;
            foreach ($this->nodes as $router) {
                foreach ($router instanceof IpNode && $router->type === 'router' ? $router->ports : [] as $port) {
                    if ($port->ip === $gateway) {
                        $announcements[] = ['address' => $address, 'router' => $router, 'port' => $port, 'host' => $host->ports[0]->ip];
                    }
                }
            }
        }

        return $announcements;
    }

    /**
     * Geo-DNS: имя → ближайший к клиенту узел из списка, по сумме задержек каналов.
     *
     * @param array<string, list<string>> $records
     * @return \Closure(string $name, string $client): ?string
     */
    private function geo(array $records): \Closure
    {
        $graph = [];
        foreach ($this->links as $link) {
            $a = $link->a->node->name;
            $b = $link->b->node->name;
            $graph[$a][$b] = min($graph[$a][$b] ?? INF, $link->delay + 1e-6);
            $graph[$b][$a] = min($graph[$b][$a] ?? INF, $link->delay + 1e-6);
        }
        $owners = [];
        foreach ($this->nodes as $name => $node) {
            foreach ($node->ports as $port) {
                if ($port->ip !== null) {
                    $owners[$port->ip] = $name;
                }
            }
        }
        $distances = [];
        foreach (array_unique(array_merge(...array_values($records))) as $edge) {
            $distances[$edge] = self::dijkstra($graph, $edge);
        }

        return function (string $name, string $client) use ($records, $owners, $distances): ?string {
            $short = explode('.', $name)[0];
            $edges = $records[$name] ?? $records[$short] ?? null;
            $origin = $owners[$client] ?? null;
            if ($edges === null || $origin === null) {
                return null;
            }
            usort($edges, static fn(string $x, string $y) => ($distances[$x][$origin] ?? INF) <=> ($distances[$y][$origin] ?? INF));

            return $this->nodes[$edges[0]]->ports[0]->ip;
        };
    }

    /**
     * @param array<string, array<string, float>> $graph
     * @return array<string, float>
     */
    private static function dijkstra(array $graph, string $source): array
    {
        $distance = [$source => 0.0];
        $queue = new \SplPriorityQueue();
        $queue->insert($source, 0.0);
        while (!$queue->isEmpty()) {
            $node = $queue->extract();
            foreach ($graph[$node] ?? [] as $next => $weight) {
                $candidate = $distance[$node] + $weight;
                if ($candidate < ($distance[$next] ?? INF)) {
                    $distance[$next] = $candidate;
                    $queue->insert($next, -$candidate);
                }
            }
        }

        return $distance;
    }

    /**
     * Данные DNS: плоская зона (короткие и полные имена всех узлов), записи и делегирования
     * иерархических зон, адреса корневых серверов для резолверов.
     *
     * @return array{0: array<string, array<string, string>>, 1: array<string, array<string, array<string, string>>>, 2: array<string, array<string, list<array{ns: string, address: string}>>>, 3: list<string>}
     */
    private function dnsData(): array
    {
        $flat = [];
        foreach ($this->nodes as $name => $node) {
            // хосты с DHCP адреса заранее не имеют — их имён в зоне нет
            if (!$node instanceof IpNode || ($node->ports[0]->ip ?? null) === null) {
                continue;
            }
            $addresses = ['A' => $node->ports[0]->ip];
            $ip6 = $this->slaacAddresses[$name] ?? $node->ports[0]->ip6[0]['address'] ?? null;
            if ($ip6 !== null) {
                $addresses['AAAA'] = $ip6;
            }
            $flat[$name] = $addresses;
            if ($node->domain !== null) {
                $flat["$name.{$node->domain}"] = $addresses;
            }
        }
        $configured = array_unique(array_values($this->dnsZones));
        // зона, отвечающая за имя: самая длинная настроенная зона-суффикс
        $owner = static function (string $fqdn) use ($configured): ?string {
            $best = null;
            foreach ($configured as $zone) {
                if (($zone === '' || $fqdn === $zone || str_ends_with($fqdn, ".$zone")) && ($best === null || strlen($zone) > strlen($best))) {
                    $best = $zone;
                }
            }

            return $best;
        };
        $zones = [];
        foreach ($this->nodes as $name => $node) {
            if ($node instanceof IpNode && $node->domain !== null && isset($flat[$name])) {
                $zone = $owner("$name.{$node->domain}");
                if ($zone !== null) {
                    $zones[$zone]["$name.{$node->domain}"] = $flat[$name];
                }
            }
        }
        $delegations = [];
        $rootHints = [];
        foreach ($this->dnsZones as $server => $zone) {
            $node = $this->nodes[$server];
            $ip = $node->ports[0]->ip;
            if ($zone === '') {
                $rootHints[] = $ip;
                continue;
            }
            // делегирует ближайшая зона выше
            $parent = $owner(str_contains($zone, '.') ? substr($zone, strpos($zone, '.') + 1) : '') ?? $owner('');
            $parent ??= '';
            $ns = $node->domain !== null ? "$server.{$node->domain}" : "$server.$zone";
            $delegations[$parent][$zone][] = ['ns' => $ns, 'address' => $ip];
        }

        return [$flat, $zones, $delegations, $rootHints];
    }

    /**
     * Раздачу публикует сидбокс из поля to: у него весь файл и трекер.
     *
     * @param array<string, mixed> $action
     */
    private function publishTorrent(array $action, string $path): void
    {
        $seedbox = $this->nodes[$action['to']] ?? null;
        if (!$seedbox instanceof IpNode || !in_array('torrent', $seedbox->services, true)) {
            throw new InvalidNetwork("$path.to: раздачу публикует узел с сервисом torrent, а «{$action['to']}» им не является");
        }
        $key = "{$action['to']}/{$action['file']}";
        if (isset($this->torrents[$key])) {
            if ($this->torrents[$key] !== $action['size']) {
                throw new InvalidNetwork("$path.size: файл «{$action['file']}» на {$action['to']} уже объявлен размером {$this->torrents[$key]} байт");
            }

            return;
        }
        $this->torrents[$key] = $action['size'];
        TorrentClient::of($seedbox)->publish($action['file'], $action['size']);
    }

    // --- проверки типов -------------------------------------------------------

    /**
     * @param list<string> $required
     * @param list<string> $optional
     */
    private function object(mixed $value, string $path, array $required, array $optional = []): void
    {
        if (!is_array($value) || ($value !== [] && array_is_list($value))) {
            throw new InvalidNetwork("$path: ожидается объект");
        }
        foreach ($required as $key) {
            if (!array_key_exists($key, $value)) {
                throw new InvalidNetwork("$path: нет обязательного поля «{$key}»");
            }
        }
        foreach (array_keys($value) as $key) {
            if (!in_array($key, $required, true) && !in_array($key, $optional, true)) {
                throw new InvalidNetwork("$path: неизвестное поле «{$key}»");
            }
        }
    }

    /** @return list<mixed> */
    private function list(mixed $value, string $path): array
    {
        if (!is_array($value) || !array_is_list($value)) {
            throw new InvalidNetwork("$path: ожидается массив");
        }

        return $value;
    }

    private function string(mixed $value, string $path): string
    {
        if (!is_string($value)) {
            throw new InvalidNetwork("$path: ожидается строка");
        }

        return $value;
    }

    private function number(mixed $value, string $path, float $min, float $max): float
    {
        if ((!is_int($value) && !is_float($value)) || $value < $min || $value > $max) {
            throw new InvalidNetwork("$path: ожидается число от $min до $max");
        }

        return (float) $value;
    }

    /** "tcp": {"congestion": "bbr", "sack": false, …} — недостающие поля по умолчанию. */
    private function tcpSettings(mixed $spec, string $path): TcpSettings
    {
        $flags = ['sack' => 'sack', 'window_scale' => 'windowScale', 'timestamps' => 'timestamps', 'delayed_ack' => 'delayedAck', 'nagle' => 'nagle'];
        $flags['syncookies'] = 'syncookies';
        $this->object($spec, $path, [], ['congestion', 'backlog', ...array_keys($flags)]);
        $arguments = [];
        if (array_key_exists('backlog', $spec)) {
            $arguments['backlog'] = $this->integer($spec['backlog'], "$path.backlog", 1, 65_535);
        }
        if (array_key_exists('congestion', $spec)) {
            $arguments['congestion'] = $this->enum($spec['congestion'], "$path.congestion", TcpSettings::CONGESTION);
        }
        foreach ($flags as $field => $argument) {
            if (array_key_exists($field, $spec)) {
                $arguments[$argument] = $this->boolean($spec[$field], "$path.$field");
            }
        }

        return new TcpSettings(...$arguments);
    }

    private function boolean(mixed $value, string $path): bool
    {
        if (!is_bool($value)) {
            throw new InvalidNetwork("$path: ожидается true или false");
        }

        return $value;
    }

    private function noise(mixed $value, string $path): float
    {
        return $this->number($value, $path, 0, 0.5); // BER 0.5 — уже сплошной шум
    }

    /**
     * Скорость канала: одно число для обоих направлений или пара [a→b, b→a], Мбит/с.
     *
     * @return array{0: float, 1: float} бит/с
     */
    private function bandwidth(mixed $value, string $path): array
    {
        if (!is_array($value)) {
            $mbps = $this->number($value, $path, self::MIN_BANDWIDTH_MBPS, self::MAX_BANDWIDTH_MBPS);

            return [$mbps * 1e6, $mbps * 1e6];
        }
        if (!array_is_list($value) || count($value) !== 2) {
            throw new InvalidNetwork("$path: ожидается скорость в Мбит/с — число или пара [a→b, b→a]");
        }

        return [
            $this->number($value[0], "{$path}[0]", self::MIN_BANDWIDTH_MBPS, self::MAX_BANDWIDTH_MBPS) * 1e6,
            $this->number($value[1], "{$path}[1]", self::MIN_BANDWIDTH_MBPS, self::MAX_BANDWIDTH_MBPS) * 1e6,
        ];
    }

    private function integer(mixed $value, string $path, int $min, int $max): int
    {
        if (!is_int($value) || $value < $min || $value > $max) {
            throw new InvalidNetwork("$path: ожидается целое число от $min до $max");
        }

        return $value;
    }

    private function pattern(mixed $value, string $path, string $pattern, string $expected): string
    {
        $string = $this->string($value, $path);
        if (!preg_match($pattern, $string)) {
            throw new InvalidNetwork("$path: ожидается $expected");
        }

        return $string;
    }

    /** @param list<string> $allowed */
    private function enum(mixed $value, string $path, array $allowed): string
    {
        if (!is_string($value) || !in_array($value, $allowed, true)) {
            throw new InvalidNetwork("$path: ожидается одно из значений: " . implode(', ', $allowed));
        }

        return $value;
    }

    private function ip(mixed $value, string $path): string
    {
        $ip = $this->string($value, $path);
        if (!Ip::isValid($ip)) {
            throw new InvalidNetwork("$path: «{$ip}» — некорректный IPv4-адрес");
        }

        return $ip;
    }

    private function node(mixed $value, string $path): Node
    {
        $name = $this->string($value, $path);

        return $this->nodes[$name] ?? throw new InvalidNetwork("$path: узел «{$name}» не объявлен в nodes");
    }
}
