<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Arp;
use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Icmp;
use Oleg\NetworkEmulator\Proto\Icmp6;
use Oleg\NetworkEmulator\Proto\Igmp;
use Oleg\NetworkEmulator\Proto\Ip;
use Oleg\NetworkEmulator\Proto\Ip6;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Ipv6;
use Oleg\NetworkEmulator\Proto\Mac;
use Oleg\NetworkEmulator\Proto\Tcp;
use Oleg\NetworkEmulator\Proto\Udp;
use Oleg\NetworkEmulator\Routing\RoutingProtocol;
use Oleg\NetworkEmulator\Simulation;

/**
 * Узел со стеком TCP/IP: конечное устройство (host) или маршрутизатор (router).
 * Маршрутизатор отличается тем, что пересылает чужие пакеты.
 */
final class IpNode extends Node
{
    private const DEFAULT_TTL = 64;
    private const ARP_TIMEOUT = 1.0;
    private const ARP_ATTEMPTS = 3;
    /** Сколько ждать недостающие фрагменты (RFC 791 советует 15–60 с). */
    private const REASSEMBLY_TIMEOUT = 30.0;

    public ?string $dnsServer = null;
    /** Домен узла: полное имя — имя.домен; коротким именам добавляется при поиске (search domain). */
    public ?string $domain = null;
    /** @var list<string> */
    public array $services = [];

    /** @var list<RoutingProtocol> протоколы маршрутизации маршрутизатора */
    public array $protocols = [];
    public readonly Ipv6Stack $v6;
    /** Настройки TCP: алгоритм управления перегрузкой и опции. */
    public TcpSettings $tcp;
    public ?Nat $nat = null;
    public ?Firewall $firewall = null;
    /** @var ?\Closure(Ipv4, Port): void пересылка групповых пакетов (PIM на маршрутизаторе) */
    public ?\Closure $multicastForwarder = null;

    private readonly bool $forwarding;
    private readonly RoutingTable $table;
    /** @var array<string, true> */
    private array $addresses = [];
    /** @var array<string, true> группы multicast, на которые подписан узел */
    private array $groups = [];
    /** @var array<int, list<\Closure(Ipv4, Port): void>> обработчики IP-протоколов (OSPF, PIM, туннели) */
    private array $ipHandlers = [];
    /** @var array<string, string> IP → MAC */
    private array $arpCache = [];
    /** @var array<string, array{port: Port, queue: list<string>, attempts: int, token: int}> пакеты, ждущие ARP-ответа */
    private array $arpPending = [];
    private int $arpToken = 0;
    /** @var array<int, \Closure(string, int, string, Port, Ipv4): void> */
    private array $udpSockets = [];
    /** @var array<int, \Closure(TcpConnection): void> */
    private array $tcpListeners = [];
    /** @var array<string, TcpConnection> */
    private array $tcpConnections = [];
    /** @var array<int, array<string, true>> слушающий порт → полуоткрытые соединения (SYN_RCVD) */
    private array $synQueue = [];
    /** @var array<int, true> порты, о переполнении очереди которых уже сказано в журнале */
    private array $synFloodWarned = [];
    /** @var array<int, Port> порты со строгой проверкой обратного пути (uRPF), по spl_object_id */
    private array $urpf = [];
    private ?LogThrottle $urpfJournal = null;
    /** Секрет для SYN cookies: создаётся при первой нужде. */
    private ?string $cookieSecret = null;
    /** @var array<int, \Closure(Ipv4, Icmp): void> */
    private array $icmpListeners = [];
    private int $icmpListenerId = 0;
    private int $ipId = 0;
    /** @var array<string, int> адрес назначения → MTU пути, узнанный из ICMP (Path MTU Discovery) */
    private array $pathMtu = [];
    /** @var array<string, array{parts: array<int, string>, total: ?int, first: ?Ipv4}> собираемые пакеты */
    private array $reassembly = [];
    private int $ephemeral = 0;

    public function __construct(string $name, string $type, Simulation $sim)
    {
        parent::__construct($name, $type, $sim);
        $this->forwarding = $type === 'router';
        $this->table = new RoutingTable();
        $this->v6 = new Ipv6Stack($this);
        $this->tcp = new TcpSettings();
        $this->groups[Igmp::ALL_HOSTS] = true; // все узлы IPv4 состоят в 224.0.0.1
    }

    /** Порт без адреса — у хоста, получающего адрес по DHCP. */
    public function addPort(string $mac, ?string $ip = null, ?int $prefix = null): Port
    {
        $port = parent::addPort($mac);
        if ($ip !== null && $prefix !== null) {
            $this->configure($port, $ip, $prefix);
        }

        return $port;
    }

    /** Подинтерфейс VLAN на физическом порту (router-on-a-stick): своё имя eth0.10, свой адрес, тот же MAC и канал. */
    public function addSubinterface(Port $parent, int $vlan, string $ip, int $prefix): Port
    {
        $port = new Port($this, "{$parent->name}.$vlan", $parent->mac, null, null);
        $port->parent = $parent;
        $port->vlan = $vlan;
        $this->ports[] = $port; // канал назначит конструктор Link — общий с физическим портом
        $this->configure($port, $ip, $prefix);

        return $port;
    }

    /** Дополнительный адрес узла без своего порта — например, anycast-адрес сервиса. */
    public function addAddress(string $ip): void
    {
        $this->addresses[$ip] = true;
    }

    /** Назначает порту адрес IPv4: подключённая сеть появляется в таблице маршрутизации. */
    public function configure(Port $port, string $ip, int $prefix): void
    {
        $port->ip = $ip;
        $port->prefix = $prefix;
        $this->addresses[$ip] = true;
        $this->table->add('connected', Ip::network($ip, $prefix), $prefix, [['gateway' => null, 'port' => $port]]);
    }

    /** Аренда DHCP истекла или узел перезагрузился: адрес и маршруты через порт пропадают. */
    public function unconfigure(Port $port): void
    {
        if ($port->ip === null) {
            return;
        }
        unset($this->addresses[$port->ip]);
        $this->table->removePort($port);
        $port->ip = $port->prefix = null;
    }

    /**
     * Статический маршрут; несколько хопов — ECMP, без хопов — blackhole (Null0).
     *
     * @param list<array{gateway: ?string, port: ?Port}> $hops
     */
    public function addRoute(int $network, int $prefix, array $hops): void
    {
        $this->table->add('static', $network, $prefix, $hops);
    }

    /**
     * Протокол маршрутизации пересчитал свои маршруты; изменения попадают в журнал.
     *
     * @param list<array{network: int, prefix: int, hops: list<array{gateway: ?string, port: ?Port}>, metric: int|float}> $routes
     */
    public function setRoutes(string $source, array $routes, string $protocol): void
    {
        $changes = $this->table->replace($source, $routes);
        if ($changes !== []) {
            $this->log("$protocol: маршруты " . implode('; ', $changes));
        }
    }

    /** @return list<array{network: int, prefix: int, hops: list<array{gateway: ?string, port: ?Port}>, source: string, metric: int|float}> */
    public function routes(): array
    {
        return $this->table->all();
    }

    /** @return array{gateway: ?string, port: ?Port, route: array<string, mixed>}|null */
    public function lookup(string $dst, int $flow = 0): ?array
    {
        return $this->table->lookup($dst, $flow);
    }

    public function joinGroup(string $group): void
    {
        $this->groups[$group] = true;
    }

    public function leaveGroup(string $group): void
    {
        unset($this->groups[$group]);
    }

    /**
     * Строгий uRPF (BCP 38) на порту: пакет IPv4 принимается, только если маршрут к его отправителю
     * ведёт обратно через этот же порт. Так провайдер не выпускает из сети клиента пакеты с чужими
     * адресами отправителя.
     */
    public function checkSource(Port $port): void
    {
        $this->urpf[spl_object_id($port)] = $port;
        $this->urpfJournal ??= new LogThrottle($this);
    }

    public function ipListen(int $protocol, \Closure $handler): void
    {
        $this->ipHandlers[$protocol][] = $handler;
    }

    /** @return list<string> протоколы маршрутизации, NAT и межсетевой экран — для show и веб-интерфейса */
    public function features(): array
    {
        return array_values(array_filter([
            ...array_map(static fn(RoutingProtocol $protocol) => $protocol->describe(), $this->protocols),
            $this->nat?->describe(),
            $this->firewall?->describe(),
            $this->urpf === [] ? null : 'uRPF на портах к ' . implode(', ', array_map(static fn(Port $port) => $port->link->other($port)->node->name, array_values($this->urpf))),
        ]));
    }

    /** Router ID для OSPF и BGP: наибольший адрес интерфейса (как у Cisco без loopback). */
    public function routerId(): string
    {
        return long2ip(max(array_map(static fn(Port $port) => ip2long($port->ip), $this->addressedPorts())));
    }

    /**
     * Порты с адресом IPv4 — интерфейсы протоколов маршрутизации. Физический порт транка
     * с подинтерфейсами VLAN сам адреса не имеет.
     *
     * @return list<Port>
     */
    public function addressedPorts(): array
    {
        return array_values(array_filter($this->ports, static fn(Port $port) => $port->ip !== null));
    }

    public function ownsAddress(string $ip): bool
    {
        return isset($this->addresses[$ip]) || $this->v6->owns($ip);
    }

    /** Адрес, с которого узел отправит пакет к $dst, или null, если маршрута нет. */
    public function sourceAddressFor(string $dst): ?string
    {
        if ($this->ownsAddress($dst)) {
            return $dst;
        }
        if (Ip6::is($dst)) {
            return $this->v6->sourceFor($dst);
        }

        return $this->route($dst)['port']->ip ?? null; // нет маршрута или blackhole
    }

    public function ephemeralPort(): int
    {
        return 49152 + ($this->ephemeral++ % 16384);
    }

    /** Свободный случайный порт UDP (RFC 6056): угадать его постороннему не легче, чем 16-битное число. */
    public function randomUdpPort(): int
    {
        do {
            $port = $this->sim->rng->getInt(1024, 65535);
        } while (isset($this->udpSockets[$port]));

        return $port;
    }

    // --- приём ---------------------------------------------------------------

    public function receive(Port $port, string $frame): void
    {
        $vlan = Ethernet::vlanOf($frame);
        if ($vlan !== null) {
            // кадр с тегом — подинтерфейсу своего VLAN; если такого нет, кадр не наш
            foreach ($this->ports as $sub) {
                if ($sub->parent === $port && $sub->vlan === $vlan) {
                    $this->receive($sub, Ethernet::untag($frame));
                }
            }

            return;
        }
        $ethernet = Ethernet::decode($frame);
        if ($ethernet->dst !== $port->mac && (ord($ethernet->dst[0]) & 1) === 0) {
            return; // чужой кадр, разосланный коммутатором; broadcast и multicast разбирает IP
        }
        match ($ethernet->type) {
            Ethernet::ARP => $this->receiveArp($port, Arp::decode($ethernet->payload)),
            Ethernet::IPV4 => $this->receiveIp($port, Ipv4::decode($ethernet->payload)),
            Ethernet::IPV6 => $this->v6->receive($port, Ipv6::decode($ethernet->payload)),
            default => null,
        };
    }

    private function receiveArp(Port $port, Arp $arp): void
    {
        $forMe = $arp->targetIp === $port->ip;
        if ($forMe && $arp->op === Arp::REQUEST) {
            $reply = new Arp(Arp::REPLY, $port->mac, $port->ip, $arp->senderMac, $arp->senderIp);
            $this->sendFrame($port, $arp->senderMac, Ethernet::ARP, $reply->encode());
        }
        // RFC 826: запоминаем отправителя, если запрос адресован нам или запись о нём уже есть
        if ($forMe || isset($this->arpCache[$arp->senderIp])) {
            $this->arpCache[$arp->senderIp] = $arp->senderMac;
            $this->flushArpQueue($arp->senderIp);
        }
    }

    private function receiveIp(Port $port, Ipv4 $packet): void
    {
        if (isset($this->urpf[spl_object_id($port)]) && $packet->src !== '0.0.0.0' && !$this->table->reachableVia($packet->src, $port)) {
            $this->urpfJournal->log($port->name, static fn() => sprintf(
                'uRPF: с порта %s (%s) отброшен пакет %s → %s — обратный маршрут к отправителю ведёт не через этот порт',
                $port->name,
                $port->link->other($port)->node->name,
                $packet->src,
                $packet->dst,
            ));

            return;
        }
        if ($this->nat !== null && $port === $this->nat->outside && $packet->dst === $port->ip) {
            // трансляция нужна целому пакету: фрагменты сначала собираются
            $packet = $packet->isFragment() ? $this->reassemble($packet) : $packet;
            if ($packet === null) {
                return;
            }
            $packet = $this->nat->inbound($packet);
        }
        if ($this->ownsAddress($packet->dst) || $packet->dst === Ip::BROADCAST || isset($this->groups[$packet->dst])) {
            $packet = $packet->isFragment() ? $this->reassemble($packet) : $packet;
            if ($packet !== null) {
                $this->deliver($packet, $port);
            }

            return;
        }
        if (Ip::isMulticast($packet->dst)) {
            if ($packet->protocol === Igmp::PROTOCOL && isset($this->ipHandlers[Igmp::PROTOCOL])) {
                $this->deliver($packet, $port); // отчёты IGMP маршрутизатор слушает во всех группах
            } elseif ($this->multicastForwarder !== null) {
                ($this->multicastForwarder)($packet, $port);
            }

            return;
        }
        if (!$this->forwarding) {
            return;
        }
        if ($packet->ttl <= 1) {
            $this->sendIcmpError($packet, Icmp::TIME_EXCEEDED, 0, $port->ip);

            return;
        }
        $route = $this->route($packet->dst, self::flowHash($packet));
        if ($route === null) {
            $this->sendIcmpError($packet, Icmp::UNREACHABLE, Icmp::NET_UNREACHABLE, $port->ip);

            return;
        }
        if ($route['port'] === null) {
            return; // blackhole
        }
        if (!$this->filter($packet, $port, $route['port'])) {
            return;
        }
        $packet->ttl--;
        if ($this->nat !== null && $route['port'] === $this->nat->outside) {
            $packet = $packet->isFragment() ? $this->reassemble($packet) : $packet;
            if ($packet === null) {
                return;
            }
            $packet = $this->nat->outbound($packet);
        }
        $this->output($route['port'], $route['gateway'] ?? $packet->dst, $packet, $port);
    }

    private function deliver(Ipv4 $packet, ?Port $port = null): void
    {
        $packet->protocol === Ipv4::ICMP ? $this->deliverIcmp($packet, Icmp::decode($packet->payload)) : $this->deliverTransport($packet, $port);
    }

    /** Доставка UDP, TCP и протоколов маршрутизации — общая для IPv4 и IPv6. */
    public function deliverTransport(Ipv4|Ipv6 $packet, ?Port $port): void
    {
        match ($packet->protocol) {
            Ipv4::UDP => $this->deliverUdp($packet, Udp::decode($packet->payload), $port),
            Ipv4::TCP => $this->deliverTcp($packet, Tcp::decode($packet->payload)),
            default => $port === null ? null : array_map(static fn(\Closure $handler) => $handler($packet, $port), $this->ipHandlers[$packet->protocol] ?? []),
        };
    }

    /**
     * ICMP-сообщение для подписчиков (ping, traceroute) и для TCP-соединения, чей сегмент
     * процитирован в ошибке. IPv6 передаёт сюда ошибки и echo reply.
     */
    public function notifyIcmp(Ipv4|Ipv6 $packet, Icmp|Icmp6 $icmp): void
    {
        if ($icmp->isError()) {
            $original = $icmp->original();
            $mtu = $icmp->nextHopMtu();
            if ($mtu !== null && $mtu >= 68 && $mtu < ($this->pathMtu[$original->dst] ?? PHP_INT_MAX)) {
                $this->pathMtu[$original->dst] = $mtu;
                $this->log("PMTUD: MTU пути до {$original->dst} — $mtu (сообщил {$packet->src})");
            }
            if ($original->protocol === Ipv4::TCP && strlen($original->payload) >= 4) {
                ['src' => $srcPort, 'dst' => $dstPort] = unpack('nsrc/ndst', $original->payload);
                $this->tcpConnections[TcpConnection::makeKey($original->src, $srcPort, $original->dst, $dstPort)] ?->icmpError($icmp);
            }
        }
        foreach ($this->icmpListeners as $listener) {
            $listener($packet, $icmp);
        }
    }

    /** Межсетевой экран для пересылаемого пакета; false — пакет отброшен (при reject — с ответом). */
    public function filter(Ipv4|Ipv6 $packet, Port $in, Port $out): bool
    {
        $verdict = $this->firewall?->check($packet, $in, $out) ?? 'accept';
        if ($verdict === 'reject') {
            if ($packet->protocol === Ipv4::TCP) {
                $this->sendReset($packet, Tcp::decode($packet->payload));
            } elseif ($packet instanceof Ipv6) {
                $this->v6->error($packet, Icmp6::UNREACHABLE, 1, $in);
            } else {
                $this->sendIcmpError($packet, Icmp::UNREACHABLE, Icmp::ADMIN_PROHIBITED, $in->ip);
            }
        }

        return $verdict === 'accept';
    }

    /** Хеш потока для ECMP: адреса, протокол и порты — пакеты одного разговора идут одним путём. */
    private static function flowHash(Ipv4 $packet): int
    {
        $ports = in_array($packet->protocol, [Ipv4::TCP, Ipv4::UDP], true) ? substr($packet->payload, 0, 4) : '';
        $ends = [$packet->src, $packet->dst];
        sort($ends); // оба направления разговора — одним путём

        return crc32("{$ends[0]}|{$ends[1]}|{$packet->protocol}|" . ($packet->src === $ends[0] ? $ports : substr($ports, 2) . substr($ports, 0, 2)));
    }

    private function deliverIcmp(Ipv4 $packet, Icmp $icmp): void
    {
        if ($icmp->type === Icmp::ECHO_REQUEST) {
            $reply = new Icmp(Icmp::ECHO_REPLY, 0, $icmp->rest, $icmp->data);
            $this->sendIp($packet->dst, $packet->src, Ipv4::ICMP, $reply->encode());

            return;
        }
        $this->notifyIcmp($packet, $icmp);
    }

    private function deliverUdp(Ipv4|Ipv6 $packet, Udp $udp, ?Port $port): void
    {
        $socket = $this->udpSockets[$udp->dstPort] ?? null;
        if ($socket === null) {
            if (!$this->ownsAddress($packet->dst)) {
                return; // на broadcast и multicast ошибкой не отвечают
            }
            $packet instanceof Ipv6
                ? $this->v6->error($packet, Icmp6::UNREACHABLE, Icmp6::PORT_UNREACHABLE, null)
                : $this->sendIcmpError($packet, Icmp::UNREACHABLE, Icmp::PORT_UNREACHABLE, $packet->dst);

            return;
        }
        try {
            $socket($packet->src, $udp->srcPort, $udp->payload, $port, $packet);
        } catch (\UnexpectedValueException $e) {
            // приложение не разобрало датаграмму: настоящий сервис её просто выбрасывает
            $this->log("UDP: датаграмма {$packet->src}:{$udp->srcPort} → порт {$udp->dstPort} не разобрана и отброшена ({$e->getMessage()})");
        }
    }

    private function deliverTcp(Ipv4|Ipv6 $packet, Tcp $segment): void
    {
        $key = TcpConnection::makeKey($packet->dst, $segment->dstPort, $packet->src, $segment->srcPort);
        if (isset($this->tcpConnections[$key])) {
            $this->tcpConnections[$key]->receive($segment);

            return;
        }
        $accept = $this->tcpListeners[$segment->dstPort] ?? null;
        $flags = $segment->flags & (Tcp::SYN | Tcp::ACK | Tcp::RST);
        if ($accept !== null && $flags === Tcp::SYN) {
            if (count($this->synQueue[$segment->dstPort] ?? []) >= $this->tcp->backlog) {
                $this->synQueueFull($packet, $segment);

                return;
            }
            $connection = new TcpConnection($this, $packet->dst, $segment->dstPort, $packet->src, $segment->srcPort);
            $this->synQueue[$segment->dstPort][$key] = true;
            $connection->onConnected = function () use ($connection, $accept, $key): void {
                unset($this->synQueue[$connection->localPort][$key]);
                $accept($connection);
            };
            $this->tcpConnections[$key] = $connection;
            $connection->accept($segment);

            return;
        }
        if ($accept !== null && $flags === Tcp::ACK && $this->tcp->syncookies && $this->acceptCookie($packet, $segment, $accept)) {
            return;
        }
        $this->sendReset($packet, $segment); // порт закрыт
    }

    /**
     * Очередь полуоткрытых соединений порта заполнена — признак SYN flood. Без SYN cookies новый SYN
     * отбрасывается (клиент повторит его по таймеру), с ними сервер отвечает SYN/ACK, ничего не запоминая.
     */
    private function synQueueFull(Ipv4|Ipv6 $packet, Tcp $syn): void
    {
        if (!isset($this->synFloodWarned[$syn->dstPort])) {
            $this->synFloodWarned[$syn->dstPort] = true;
            $this->log(sprintf(
                'TCP: возможен SYN flood на порту %d — очередь полуоткрытых соединений заполнена (%d), %s',
                $syn->dstPort,
                $this->tcp->backlog,
                $this->tcp->syncookies ? 'отвечаем SYN cookies' : 'новые SYN отбрасываются',
            ));
        }
        if (!$this->tcp->syncookies) {
            return;
        }
        $tuple = TcpConnection::makeKey($packet->dst, $syn->dstPort, $packet->src, $syn->srcPort);
        $cookie = SynCookie::make($this->cookieSecret(), $tuple, $syn->seq, $syn->options['mss'] ?? 536, $this->sim->now());
        $reply = new Tcp($syn->dstPort, $syn->srcPort, $cookie['seq'], $syn->seq + 1, Tcp::SYN | Tcp::ACK, 0xFFFF, '', ['mss' => $cookie['mss']]);
        $this->sendIp($packet->dst, $packet->src, Ipv4::TCP, $reply->encode($packet->dst, $packet->src));
    }

    /** ACK на SYN/ACK с cookie: соединение восстанавливается из номеров; false — это не наш cookie. */
    private function acceptCookie(Ipv4|Ipv6 $packet, Tcp $ack, \Closure $accept): bool
    {
        if ($this->cookieSecret === null) {
            return false; // cookies ещё не выдавались
        }
        $key = TcpConnection::makeKey($packet->dst, $ack->dstPort, $packet->src, $ack->srcPort);
        $mss = SynCookie::check($this->cookieSecret, $key, $ack->seq - 1, $ack->ack - 1, $this->sim->now());
        if ($mss === null) {
            return false;
        }
        $connection = new TcpConnection($this, $packet->dst, $ack->dstPort, $packet->src, $ack->srcPort, $ack->ack - 1);
        $connection->acceptCookie($ack, $mss);
        $this->tcpConnections[$key] = $connection;
        $this->log("TCP: соединение с {$packet->src}:{$ack->srcPort} восстановлено по SYN cookie");
        $accept($connection);
        $connection->receive($ack); // в том же сегменте могут быть данные

        return true;
    }

    private function cookieSecret(): string
    {
        return $this->cookieSecret ??= $this->sim->rng->getBytes(16);
    }

    /**
     * RST в ответ на сегмент (RFC 793, раздел «Reset Generation») — от имени его получателя.
     * Так отвечает и закрытый порт, и межсетевой экран с действием reject.
     */
    public function sendReset(Ipv4|Ipv6 $packet, Tcp $segment): void
    {
        if ($segment->flags & Tcp::RST) {
            return;
        }
        $length = strlen($segment->payload) + ($segment->flags & Tcp::SYN ? 1 : 0) + ($segment->flags & Tcp::FIN ? 1 : 0);
        $reset = $segment->flags & Tcp::ACK
            ? new Tcp($segment->dstPort, $segment->srcPort, $segment->ack, 0, Tcp::RST, 0)
            : new Tcp($segment->dstPort, $segment->srcPort, 0, $segment->seq + $length, Tcp::RST | Tcp::ACK, 0);
        $this->sendIp($packet->dst, $packet->src, Ipv4::TCP, $reset->encode($packet->dst, $packet->src));
    }

    // --- отправка ------------------------------------------------------------

    public function sendIp(string $src, string $dst, int $protocol, string $payload, int $ttl = self::DEFAULT_TTL): bool
    {
        if (!$this->up) {
            return false;
        }
        if (Ip6::is($dst)) {
            return $this->v6->sendPacket($src, $dst, $protocol, $payload, $ttl);
        }
        $this->ipId = ($this->ipId + 1) & 0xFFFF;
        // TCP подбирает размер сегментов по MTU пути и запрещает фрагментацию (DF), остальные — нет
        $packet = new Ipv4($src, $dst, $protocol, $payload, $ttl, $this->ipId, dontFragment: $protocol === Ipv4::TCP);
        if ($this->ownsAddress($dst)) {
            $this->sim->after(0.0, fn() => $this->deliver($packet)); // loopback: в сеть не попадает

            return true;
        }
        $route = $this->route($dst, self::flowHash($packet));
        if ($route === null || $route['port'] === null) {
            return false;
        }
        $this->output($route['port'], $route['gateway'] ?? $dst, $packet, null);

        return true;
    }

    /**
     * Пакет в канал с учётом его MTU: больший пакет фрагментируется, а с флагом DF отбрасывается
     * с ICMP fragmentation needed отправителю (если пакет пересылается).
     */
    private function output(Port $port, string $nextHop, Ipv4 $packet, ?Port $inPort): void
    {
        $mtu = $port->link->mtu;
        if ($packet->length() <= $mtu) {
            $this->transmitIp($port, $nextHop, $packet->encode());

            return;
        }
        if ($packet->dontFragment) {
            if ($inPort !== null) {
                $this->sendIcmpError($packet, Icmp::UNREACHABLE, Icmp::FRAGMENTATION_NEEDED, $inPort->ip, $mtu);
            }

            return;
        }
        foreach ($packet->fragment($mtu) as $fragment) {
            $this->transmitIp($port, $nextHop, $fragment->encode());
        }
    }

    /** Сборка фрагментов; null — пакет ещё не собран. */
    private function reassemble(Ipv4 $fragment): ?Ipv4
    {
        $key = "{$fragment->src}|{$fragment->dst}|{$fragment->protocol}|{$fragment->id}";
        if (!isset($this->reassembly[$key])) {
            $this->reassembly[$key] = ['parts' => [], 'total' => null, 'first' => null];
            $this->sim->after(self::REASSEMBLY_TIMEOUT, function () use ($key, $fragment): void {
                $pending = $this->reassembly[$key] ?? null;
                if ($pending === null) {
                    return;
                }
                unset($this->reassembly[$key]);
                $this->log("IP: пакет {$fragment->src} → {$fragment->dst} id={$fragment->id} не собран за 30 с, фрагментов: " . count($pending['parts']));
                if ($pending['first'] !== null) {
                    $this->sendIcmpError($pending['first'], Icmp::TIME_EXCEEDED, 1, $fragment->dst); // reassembly time exceeded
                }
            }, background: true);
        }
        $pending = &$this->reassembly[$key];
        $pending['parts'][$fragment->offset] = $fragment->payload;
        if ($fragment->offset === 0) {
            $pending['first'] = $fragment;
        }
        if (!$fragment->moreFragments) {
            $pending['total'] = $fragment->offset + strlen($fragment->payload);
        }
        if ($pending['total'] === null) {
            return null;
        }
        ksort($pending['parts']);
        $payload = '';
        foreach ($pending['parts'] as $offset => $part) {
            if ($offset !== strlen($payload)) {
                return null; // дыра: фрагмент ещё в пути
            }
            $payload .= $part;
        }
        if (strlen($payload) !== $pending['total']) {
            return null;
        }
        unset($pending, $this->reassembly[$key]);

        return new Ipv4($fragment->src, $fragment->dst, $fragment->protocol, $payload, $fragment->ttl, $fragment->id);
    }

    /** MTU пути до адреса: узнанный из ICMP или MTU выходного канала. */
    public function pathMtu(string $dst): int
    {
        $port = Ip6::is($dst) ? $this->v6->portFor($dst) : $this->route($dst)['port'] ?? null;

        return min($this->pathMtu[$dst] ?? PHP_INT_MAX, $port?->link->mtu ?? 1500);
    }

    /** Групповой пакет, пересылаемый по дереву PIM, в порт — с учётом MTU. */
    public function forwardMulticast(Port $port, Ipv4 $packet): void
    {
        $fragments = $packet->length() <= $port->link->mtu || $packet->dontFragment ? [$packet] : $packet->fragment($port->link->mtu);
        foreach ($fragments as $fragment) {
            if ($fragment->length() <= $port->link->mtu) {
                $this->sendFrame($port, Mac::multicast($packet->dst), Ethernet::IPV4, $fragment->encode());
            }
        }
    }

    /** Пакет в конкретный порт: соседу по каналу или на групповой адрес (протоколы маршрутизации). */
    public function sendIpOn(Port $port, string $dst, int $protocol, string $payload, int $ttl = 1): void
    {
        if (!$this->up || !$port->link->isUp()) {
            return;
        }
        $this->ipId = ($this->ipId + 1) & 0xFFFF;
        // без адреса (DHCP ещё не выдал) пакеты уходят с 0.0.0.0
        $packet = (new Ipv4($port->ip ?? '0.0.0.0', $dst, $protocol, $payload, $ttl, $this->ipId))->encode();
        if (Ip::isMulticast($dst)) {
            $this->sendFrame($port, Mac::multicast($dst), Ethernet::IPV4, $packet);
        } elseif ($dst === Ip::BROADCAST) {
            $this->sendFrame($port, Mac::BROADCAST, Ethernet::IPV4, $packet);
        } else {
            $this->transmitIp($port, $dst, $packet);
        }
    }

    public function udpSendOn(Port $port, int $srcPort, string $dst, int $dstPort, string $payload, int $ttl = 1): void
    {
        $this->sendIpOn($port, $dst, Ipv4::UDP, (new Udp($srcPort, $dstPort, $payload))->encode($port->ip ?? '0.0.0.0', $dst), $ttl);
    }

    public function udpBind(int $port, \Closure $handler): void
    {
        $this->udpSockets[$port] = $handler;
    }

    public function udpClose(int $port): void
    {
        unset($this->udpSockets[$port]);
    }

    /** @param ?string $from адрес отправителя: ответ с того адреса, на который пришёл запрос (anycast) */
    public function udpSend(int $srcPort, string $dst, int $dstPort, string $payload, int $ttl = self::DEFAULT_TTL, ?string $from = null): bool
    {
        $src = $from !== null && $this->ownsAddress($from) ? $from : $this->sourceAddressFor($dst);

        return $src !== null
            && $this->sendIp($src, $dst, Ipv4::UDP, (new Udp($srcPort, $dstPort, $payload))->encode($src, $dst), $ttl);
    }

    public function icmpSend(string $dst, Icmp|Icmp6 $message): bool
    {
        if ($message instanceof Icmp6) {
            return $this->up && $this->v6->sendIcmp($dst, $message);
        }
        $src = $this->sourceAddressFor($dst);

        return $src !== null && $this->sendIp($src, $dst, Ipv4::ICMP, $message->encode());
    }

    /** Подписка на входящие ICMP-сообщения (кроме echo request, на который стек отвечает сам). */
    public function icmpListen(\Closure $listener): int
    {
        $this->icmpListeners[++$this->icmpListenerId] = $listener;

        return $this->icmpListenerId;
    }

    public function icmpUnlisten(int $id): void
    {
        unset($this->icmpListeners[$id]);
    }

    public function tcpListen(int $port, \Closure $onAccept): void
    {
        $this->tcpListeners[$port] = $onAccept;
    }

    /**
     * Создаёт исходящее соединение; после настройки обработчиков вызовите connect().
     *
     * @param ?string $src свой адрес отправителя (как update-source в BGP); по умолчанию — адрес выходного порта
     */
    public function tcpOpen(string $dst, int $port, ?string $src = null): ?TcpConnection
    {
        if ($src !== null && $this->sourceAddressFor($dst) === null) {
            return null;
        }
        $src ??= $this->sourceAddressFor($dst);
        if ($src === null) {
            return null;
        }
        $connection = new TcpConnection($this, $src, $this->ephemeralPort(), $dst, $port);
        $this->tcpConnections[$connection->key()] = $connection;

        return $connection;
    }

    public function tcpSend(TcpConnection $connection, Tcp $segment): void
    {
        $this->sendIp(
            $connection->localIp,
            $connection->remoteIp,
            Ipv4::TCP,
            $segment->encode($connection->localIp, $connection->remoteIp),
        );
    }

    public function tcpForget(TcpConnection $connection): void
    {
        unset($this->tcpConnections[$connection->key()], $this->synQueue[$connection->localPort][$connection->key()]);
    }

    private function sendIcmpError(Ipv4 $original, int $type, int $code, string $src, int $mtu = 0): void
    {
        if ($original->offset > 0 || ($original->protocol === Ipv4::ICMP && Icmp::decode($original->payload)->isError())) {
            return; // на ошибку и на не первый фрагмент ошибкой не отвечают
        }
        $this->sendIp($src, $original->src, Ipv4::ICMP, Icmp::error($type, $code, $original->encode(), $mtu)->encode());
    }

    /** @return array{gateway: ?string, port: ?Port}|null маршрут через работающий порт; port null — blackhole */
    private function route(string $dst, int $flow = 0): ?array
    {
        return $this->table->lookup($dst, $flow);
    }

    // --- состояние каналов и узла ------------------------------------------------

    public function linkChanged(Port $port, bool $up): void
    {
        foreach ($this->ports as $sub) {
            if ($sub->parent === $port) {
                $this->linkChanged($sub, $up);
            }
        }
        foreach ($this->protocols as $protocol) {
            $protocol->linkChanged($port, $up);
        }
        if ($up) {
            return;
        }
        $this->v6->linkDown($port);
        // соседи за пропавшим портом могли смениться, а ждущие ARP пакеты уже не уйдут
        foreach ($this->arpPending as $ip => $pending) {
            if ($pending['port'] === $port) {
                unset($this->arpPending[$ip]);
            }
        }
        if ($port->ip !== null) {
            $this->arpCache = array_filter(
                $this->arpCache,
                static fn(string $mac, string $ip) => !Ip::inSubnet($ip, Ip::network($port->ip, $port->prefix), $port->prefix),
                ARRAY_FILTER_USE_BOTH,
            );
        }
    }

    protected function reset(): void
    {
        foreach ($this->protocols as $protocol) {
            $protocol->stop();
        }
        $this->arpCache = $this->arpPending = $this->pathMtu = $this->reassembly = $this->synQueue = $this->synFloodWarned = [];
        $this->v6->reset();
        foreach ($this->tcpConnections as $connection) {
            $connection->abort();
        }
        $this->tcpConnections = [];
    }

    protected function boot(): void
    {
        $this->v6->start();
        foreach ($this->protocols as $protocol) {
            $protocol->start();
        }
    }

    // --- ARP -----------------------------------------------------------------

    private function transmitIp(Port $port, string $nextHop, string $packet): void
    {
        if ($port->link->tunnel !== null) {
            // туннель — точка-точка: соседа искать не нужно
            $this->sendFrame($port, $port->link->other($port)->mac, Ethernet::IPV4, $packet);

            return;
        }
        if (isset($this->arpCache[$nextHop])) {
            $this->sendFrame($port, $this->arpCache[$nextHop], Ethernet::IPV4, $packet);

            return;
        }
        if (isset($this->arpPending[$nextHop])) {
            $this->arpPending[$nextHop]['queue'][] = $packet;

            return;
        }
        $this->arpPending[$nextHop] = ['port' => $port, 'queue' => [$packet], 'attempts' => 0, 'token' => ++$this->arpToken];
        $this->arpRequest($nextHop);
    }

    private function arpRequest(string $ip): void
    {
        $pending = $this->arpPending[$ip];
        $this->arpPending[$ip]['attempts']++;
        $request = new Arp(Arp::REQUEST, $pending['port']->mac, $pending['port']->ip, Mac::ZERO, $ip);
        $this->sendFrame($pending['port'], Mac::BROADCAST, Ethernet::ARP, $request->encode());

        $this->sim->after(self::ARP_TIMEOUT, function () use ($ip, $pending): void {
            $current = $this->arpPending[$ip] ?? null;
            if ($current === null || $current['token'] !== $pending['token']) {
                return; // адрес уже разрешён
            }
            if ($current['attempts'] < self::ARP_ATTEMPTS) {
                $this->arpRequest($ip);

                return;
            }
            unset($this->arpPending[$ip]);
            $this->log(sprintf('ARP: %s не отвечает, отброшено пакетов: %d', $ip, count($current['queue'])));
        });
    }

    private function flushArpQueue(string $ip): void
    {
        $pending = $this->arpPending[$ip] ?? null;
        if ($pending === null) {
            return;
        }
        unset($this->arpPending[$ip]);
        foreach ($pending['queue'] as $packet) {
            $this->sendFrame($pending['port'], $this->arpCache[$ip], Ethernet::IPV4, $packet);
        }
    }

    private function sendFrame(Port $port, string $dstMac, int $type, string $payload): void
    {
        $port->send((new Ethernet($dstMac, $port->mac, $type, $payload))->encode());
    }
}
