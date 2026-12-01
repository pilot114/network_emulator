<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Oleg\NetworkEmulator\App\Dht;
use Oleg\NetworkEmulator\App\Http2Session;
use Oleg\NetworkEmulator\App\Http3Session;
use Oleg\NetworkEmulator\App\SipPhone;
use Oleg\NetworkEmulator\App\StreamServer;
use Oleg\NetworkEmulator\App\TorrentClient;
use Oleg\NetworkEmulator\App\TorrentTracker;
use Oleg\NetworkEmulator\Net\Tunnel;
use Oleg\NetworkEmulator\Proto\Arp;
use Oleg\NetworkEmulator\Proto\Bgp;
use Oleg\NetworkEmulator\Proto\Bpdu;
use Oleg\NetworkEmulator\Proto\BitTorrent;
use Oleg\NetworkEmulator\Proto\Dhcp;
use Oleg\NetworkEmulator\Proto\Dns;
use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Icmp;
use Oleg\NetworkEmulator\Proto\Icmp6;
use Oleg\NetworkEmulator\Proto\Igmp;
use Oleg\NetworkEmulator\Proto\Ip6;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Ipv6;
use Oleg\NetworkEmulator\Proto\Mac;
use Oleg\NetworkEmulator\Proto\Ospf;
use Oleg\NetworkEmulator\Proto\Pim;
use Oleg\NetworkEmulator\Proto\Quic;
use Oleg\NetworkEmulator\Proto\Rip;
use Oleg\NetworkEmulator\Proto\Rtp;
use Oleg\NetworkEmulator\Proto\Tcp;
use Oleg\NetworkEmulator\Proto\Udp;
use Oleg\NetworkEmulator\Proto\Wifi;

/**
 * Однострочное описание кадра в стиле tcpdump, общее для консоли и веб-интерфейса.
 * Кадры нужно передавать в порядке времени: номера TCP показываются относительно SYN.
 */
final class FrameDescriber
{
    /** Порты, данные на которых относятся к HTTP (веб-сервер и трекер BitTorrent). */
    private const HTTP_PORTS = [80, TorrentTracker::PORT];

    /** @var array<string, int> начальный номер по направлению потока */
    private array $isn = [];
    /** @var ?array{seq: int, ack: ?int, len: int} номера TCP последнего описанного сегмента (относительные) */
    private ?array $tcp = null;

    /**
     * @return array{protocol: string, text: string, flow: ?string}
     *         flow — ключ разговора (одинаков для обоих направлений), он же подпись для человека
     */
    public function describe(string $frame, int $linktype = Ethernet::LINKTYPE): array
    {
        $this->tcp = null;
        if ($linktype === Tunnel::LINKTYPE_RAW) {
            // туннельный интерфейс: «сырой» IP-пакет без канального заголовка
            return $this->describeEthernet(new Ethernet(Mac::ZERO, Mac::ZERO, ord($frame[0] ?? "\0") >> 4 === 6 ? Ethernet::IPV6 : Ethernet::IPV4, $frame));
        }
        if ($linktype !== Wifi::LINKTYPE) {
            $ethernet = Ethernet::decode($frame);
            $info = $this->describeEthernet($ethernet);
            if ($ethernet->vlan !== null) {
                $info['text'] = "802.1Q VLAN {$ethernet->vlan}  {$info['text']}";
            }

            return $info;
        }
        $wifi = Wifi::decode($frame);
        if ($wifi['ethernet'] === null) {
            return ['protocol' => 'WLAN', 'text' => '802.11 ACK → ' . Mac::format($wifi['receiver']), 'flow' => null];
        }
        $info = $this->describeEthernet($wifi['ethernet']);
        if ($wifi['retry']) {
            $info['text'] = "802.11 повтор  {$info['text']}";
        }

        return $info;
    }

    /** @return array{protocol: string, text: string, flow: ?string} */
    private function describeEthernet(Ethernet $ethernet): array
    {
        if ($ethernet->type === Ethernet::ARP) {
            $arp = Arp::decode($ethernet->payload);

            return [
                'protocol' => 'ARP',
                'text' => $arp->op === Arp::REQUEST
                    ? "ARP кто имеет {$arp->targetIp}? сообщите {$arp->senderIp}"
                    : "ARP {$arp->senderIp} это " . Mac::format($arp->senderMac),
                'flow' => self::flow('ARP', $arp->senderIp, $arp->targetIp),
            ];
        }
        if ($ethernet->type === Ethernet::IPV6) {
            $ip = Ipv6::decode($ethernet->payload);
            if ($ip->fragment !== null && $ip->fragment['offset'] > 0) {
                return self::fragment($ip, "IPv6 {$ip->src} > {$ip->dst} hlim={$ip->ttl}", $ip->fragment['offset'] << 3, $ip->fragment['more'], $ip->fragment['id']);
            }
            [$protocol, $text] = match ($ip->protocol) {
                Ipv6::ICMP => $this->describeIcmp6($ip, Icmp6::decode($ip->payload)),
                Ipv4::UDP => $this->describeUdp(Udp::decode($ip->payload)),
                Ipv4::TCP => $this->describeTcp($ip, Tcp::decode($ip->payload)),
                default => ['?', "IPv6 next header {$ip->protocol}"],
            };

            $first = $ip->fragment !== null ? "  (фрагмент 1, id={$ip->fragment['id']})" : '';

            return ['protocol' => $protocol, 'text' => "IPv6 {$ip->src} > {$ip->dst} hlim={$ip->ttl}{$first}  $text", 'flow' => self::ipFlow($ip)] + $this->details($ip);
        }
        if (Bpdu::isBpdu($ethernet)) {
            return ['protocol' => 'STP', 'text' => Bpdu::decode($ethernet->payload)->describe(), 'flow' => null];
        }
        if ($ethernet->type !== Ethernet::IPV4) {
            return ['protocol' => '?', 'text' => sprintf('ethertype 0x%04x', $ethernet->type), 'flow' => null];
        }
        $ip = Ipv4::decode($ethernet->payload);
        if ($ip->offset > 0) {
            return self::fragment($ip, "IP {$ip->src} > {$ip->dst} ttl={$ip->ttl}", $ip->offset, $ip->moreFragments, $ip->id);
        }
        [$protocol, $text] = match ($ip->protocol) {
            Ipv4::ICMP => ['ICMP', $this->describeIcmp(Icmp::decode($ip->payload))],
            Ipv4::UDP => $this->describeUdp(Udp::decode($ip->payload)),
            Ipv4::TCP => $this->describeTcp($ip, Tcp::decode($ip->payload)),
            Ospf::PROTOCOL => ['OSPF', Ospf::decode($ip->payload)->describe()],
            Igmp::PROTOCOL => ['IGMP', Igmp::decode($ip->payload)->describe()],
            Pim::PROTOCOL => ['PIM', Pim::decode($ip->payload)->describe()],
            Tunnel::GRE => ['GRE', self::describeGre($ip->payload)],
            Tunnel::ESP => ['ESP', self::describeEsp($ip->payload)],
            default => ['?', "IP-протокол {$ip->protocol}"],
        };

        $first = $ip->moreFragments ? "  (фрагмент 1, id={$ip->id})" : '';

        return ['protocol' => $protocol, 'text' => "IP {$ip->src} > {$ip->dst} ttl={$ip->ttl}{$first}  $text", 'flow' => self::ipFlow($ip)] + $this->details($ip);
    }

    /** Записи TLS в сегменте: открытое рукопожатие видно, остальное зашифровано. */
    private static function describeTls(string $payload): string
    {
        $parts = [];
        for ($offset = 0; $offset + 5 <= strlen($payload);) {
            ['type' => $type, 'length' => $length] = unpack('Ctype/x2/nlength', $payload, $offset);
            $parts[] = match ($type) {
                22 => 'TLS ' . match (ord($payload[$offset + 5] ?? "\0")) {
                    1 => 'ClientHello',
                    2 => 'ServerHello',
                    default => 'Handshake',
                },
                20 => 'TLS ChangeCipherSpec',
                23 => "TLS запись, зашифровано $length байт",
                21 => 'TLS Alert',
                default => 'TLS (продолжение)',
            };
            $offset += 5 + $length;
        }

        return $parts === [] ? 'TLS (продолжение записи)' : implode('; ', $parts);
    }

    /** Пакеты QUIC в датаграмме: тип и идентификаторы видны, номер пакета и кадры зашифрованы. */
    private static function describeQuic(string $datagram): string
    {
        $parts = [];
        for ($offset = 0; $offset < strlen($datagram);) {
            $header = Quic::header($datagram, $offset, 8);
            if ($header === null) {
                break;
            }
            $parts[] = match ($header['level']) {
                'initial' => 'QUIC Initial',
                'handshake' => 'QUIC Handshake',
                'application' => 'QUIC 1-RTT',
            } . ' DCID ' . bin2hex($header['dcid']) . ', ' . ($header['end'] - $offset) . ' байт';
            $offset = $header['end'];
        }

        return implode('; ', $parts);
    }

    private static function describeEsp(string $payload): string
    {
        ['spi' => $spi, 'seq' => $seq] = unpack('Nspi/Nseq', $payload);

        return sprintf('ESP SPI 0x%x seq=%d, зашифровано %d байт', $spi, $seq, max(0, strlen($payload) - 32));
    }

    /** GRE: внутри — целый IP-пакет, его и описываем. */
    private static function describeGre(string $payload): string
    {
        $inner = substr($payload, 4);
        if (unpack('n', $payload, 2)[1] !== Ethernet::IPV4 || strlen($inner) < 20) {
            return 'GRE';
        }
        $ip = Ipv4::decode($inner);

        return "GRE  внутри: IP {$ip->src} > {$ip->dst} протокол {$ip->protocol}, " . strlen($inner) . ' байт';
    }

    /**
     * Не первый фрагмент: заголовка транспортного протокола в нём нет.
     *
     * @return array{protocol: string, text: string, flow: string}
     */
    private static function fragment(Ipv4|Ipv6 $ip, string $header, int $offset, bool $more, int $id): array
    {
        $protocol = match ($ip->protocol) {
            Ipv4::ICMP => 'ICMP',
            Ipv6::ICMP => 'ICMPv6',
            Ipv4::TCP => 'TCP',
            default => 'UDP',
        };

        return [
            'protocol' => $protocol,
            'text' => sprintf('%s  фрагмент id=%d, данные с %d байта, %d байт%s', $header, $id, $offset, strlen($ip->payload), $more ? '' : ', последний'),
            'flow' => self::flow($protocol, $ip->src, $ip->dst),
        ];
    }

    private function describeIcmp(Icmp $icmp): string
    {
        return match ($icmp->type) {
            Icmp::ECHO_REQUEST => "ICMP echo request id={$icmp->id()} seq={$icmp->seq()}",
            Icmp::ECHO_REPLY => "ICMP echo reply id={$icmp->id()} seq={$icmp->seq()}",
            Icmp::TIME_EXCEEDED, Icmp::UNREACHABLE => "ICMP {$icmp->errorText()} для {$icmp->original()->dst}",
            default => "ICMP type {$icmp->type} code {$icmp->code}",
        };
    }

    /** @return array{0: string, 1: string} NDP — отдельно от остального ICMPv6, как ARP от IPv4 */
    private function describeIcmp6(Ipv6 $ip, Icmp6 $icmp): array
    {
        return match ($icmp->type) {
            Icmp6::NEIGHBOR_SOLICITATION => ['NDP', $ip->src === Ip6::UNSPECIFIED
                ? "NDP проверка уникальности адреса {$icmp->target()} (DAD)"
                : "NDP кто имеет {$icmp->target()}? сообщите {$ip->src}"],
            Icmp6::NEIGHBOR_ADVERTISEMENT => ['NDP', "NDP {$icmp->target()} это " . Mac::format($icmp->linkAddress() ?? Mac::ZERO) . ($icmp->isRouterFlag() ? ' (маршрутизатор)' : '')],
            Icmp6::ROUTER_SOLICITATION => ['NDP', 'NDP запрос маршрутизатора (RS)'],
            Icmp6::ROUTER_ADVERTISEMENT => ['NDP', 'NDP объявление маршрутизатора (RA)' . (($prefix = $icmp->prefix()) !== null ? ": префикс {$prefix['prefix']}/{$prefix['length']}" : '')],
            Icmp6::ECHO_REQUEST => ['ICMPv6', "ICMPv6 echo request id={$icmp->id()} seq={$icmp->seq()}"],
            Icmp6::ECHO_REPLY => ['ICMPv6', "ICMPv6 echo reply id={$icmp->id()} seq={$icmp->seq()}"],
            default => ['ICMPv6', $icmp->isError() ? "ICMPv6 {$icmp->errorText()} для {$icmp->original()->dst}" : "ICMPv6 type {$icmp->type} code {$icmp->code}"],
        };
    }

    /** @return array{0: string, 1: string} */
    private function describeUdp(Udp $udp): array
    {
        if (in_array(Http3Session::PORT, [$udp->srcPort, $udp->dstPort], true)) {
            return ['QUIC', sprintf('UDP %d > %d  %s', $udp->srcPort, $udp->dstPort, self::describeQuic($udp->payload))];
        }
        if (in_array(StreamServer::PORT, [$udp->srcPort, $udp->dstPort], true)) {
            if (str_starts_with($udp->payload, 'PLAY')) {
                return ['RTP', "UDP {$udp->srcPort} > {$udp->dstPort}  запрос трансляции «{$udp->payload}»"];
            }
            $rtp = Rtp::decode($udp->payload);

            return ['RTP', sprintf('RTP PT=%d seq=%d ts=%d ssrc=%08x len=%d', $rtp->payloadType, $rtp->sequence, $rtp->timestamp, $rtp->ssrc, strlen($rtp->payload))];
        }
        if ($udp->srcPort === Dht::PORT && $udp->dstPort === Dht::PORT && ($dht = Dht::describe($udp->payload)) !== null) {
            return ['DHT', $dht];
        }
        if ($udp->srcPort === SipPhone::PORT || $udp->dstPort === SipPhone::PORT) {
            $sip = SipPhone::parse($udp->payload);

            return ['SIP', 'SIP ' . ($sip['first'] ?? 'обрывок сообщения') . (($sip['body'] ?? '') !== '' ? ' + SDP' : '')];
        }
        // голос RTP на чётных портах от 16384 (как в телефонах): версия 2, PCMU
        if ($udp->srcPort >= 16384 && $udp->dstPort >= 16384 && $udp->dstPort < 32768 && strlen($udp->payload) >= 12 && ord($udp->payload[0]) === 0x80) {
            $rtp = Rtp::decode($udp->payload);

            return ['RTP', sprintf('RTP голос PT=%d seq=%d ts=%d ssrc=%08x', $rtp->payloadType, $rtp->sequence, $rtp->timestamp, $rtp->ssrc)];
        }
        if (array_intersect([$udp->srcPort, $udp->dstPort], [Dhcp::SERVER_PORT, Dhcp::CLIENT_PORT]) !== [] && strlen($udp->payload) >= 240) {
            return ['DHCP', Dhcp::decode($udp->payload)->describe()];
        }
        if ($udp->srcPort === Rip::PORT && $udp->dstPort === Rip::PORT) {
            return ['RIP', Rip::decode($udp->payload)->describe()];
        }
        if ($udp->srcPort !== 53 && $udp->dstPort !== 53) {
            return ['UDP', sprintf('UDP %d > %d len=%d', $udp->srcPort, $udp->dstPort, strlen($udp->payload))];
        }

        return ['DNS', Dns::decode($udp->payload)->describe()];
    }

    /** @return array{0: string, 1: string} */
    private function describeTcp(Ipv4|Ipv6 $ip, Tcp $tcp): array
    {
        $flow = self::endpoint($ip->src, $tcp->srcPort) . '>' . self::endpoint($ip->dst, $tcp->dstPort);
        $reverse = self::endpoint($ip->dst, $tcp->dstPort) . '>' . self::endpoint($ip->src, $tcp->srcPort);
        if ($tcp->flags & Tcp::SYN) {
            $this->isn[$flow] = $tcp->seq;
        }
        // относительные номера — по модулю 2^32: номер мог перейти через ноль после начального
        $seq = ($tcp->seq - ($this->isn[$flow] ?? 0)) & 0xFFFFFFFF;
        $ack = $tcp->flags & Tcp::ACK ? ($tcp->ack - ($this->isn[$reverse] ?? 0)) & 0xFFFFFFFF : null;
        $length = strlen($tcp->payload);
        $this->tcp = ['seq' => $seq, 'ack' => $ack, 'len' => $length];
        $text = sprintf('TCP %d > %d [%s] seq=%s', $tcp->srcPort, $tcp->dstPort, $tcp->flagsText(), $length > 0 ? "$seq:" . ($seq + $length) : $seq);
        if ($ack !== null) {
            $text .= " ack=$ack";
        }
        $text .= " len=$length";
        $options = $tcp->optionsText($this->isn[$reverse] ?? 0);
        if ($options !== '') {
            $text .= " <$options>";
        }
        if ($length === 0) {
            return ['TCP', $text]; // служебные сегменты (SYN, ACK, FIN) относим к TCP
        }
        $ports = [$tcp->srcPort, $tcp->dstPort];
        if (in_array(Http2Session::PORT, $ports, true)) {
            return ['TLS', "$text  " . self::describeTls($tcp->payload)];
        }
        if (in_array(Bgp::PORT, $ports, true)) {
            $message = Bgp::describe($tcp->payload);

            return ['BGP', $message === null ? $text : "$text  BGP: $message"];
        }
        if (in_array(TorrentClient::PORT, $ports, true)) {
            $message = BitTorrent::describe($tcp->payload);

            return ['BT', $message === null ? $text : "$text  BitTorrent: $message"];
        }
        if (array_intersect($ports, self::HTTP_PORTS) !== []) {
            return ['HTTP', preg_match('~^(?:GET|HTTP/1\.[01]) [^\r\n]*~', $tcp->payload, $m) ? "$text  HTTP: $m[0]" : $text];
        }

        return ['TCP', $text];
    }

    /** Разговор IP-пакета; ICMP-ошибка относится к разговору процитированного пакета. */
    private static function ipFlow(Ipv4|Ipv6 $ip): ?string
    {
        if ($ip instanceof Ipv6 && $ip->protocol === Ipv6::ICMP) {
            $icmp = Icmp6::decode($ip->payload);
            if ($icmp->isError()) {
                return self::ipFlow($icmp->original());
            }

            return match (true) {
                $icmp->isNdp() => self::flow('NDP', $ip->src, $ip->dst),
                $icmp->type === Icmp6::ECHO_REQUEST || $icmp->type === Icmp6::ECHO_REPLY => self::flow('ICMPv6', $ip->src, $ip->dst) . " id {$icmp->id()}",
                default => self::flow('ICMPv6', $ip->src, $ip->dst),
            };
        }
        if ($ip instanceof Ipv4 && $ip->protocol === Ipv4::ICMP) {
            $icmp = Icmp::decode($ip->payload);
            if ($icmp->isError()) {
                return self::ipFlow($icmp->original());
            }

            return $icmp->type === Icmp::ECHO_REQUEST || $icmp->type === Icmp::ECHO_REPLY
                ? self::flow('ICMP', $ip->src, $ip->dst) . " id {$icmp->id()}"
                : self::flow('ICMP', $ip->src, $ip->dst);
        }
        if (($ip->protocol === Ipv4::TCP || $ip->protocol === Ipv4::UDP) && strlen($ip->payload) >= 4) {
            ['src' => $src, 'dst' => $dst] = unpack('nsrc/ndst', $ip->payload);

            return self::flow($ip->protocol === Ipv4::TCP ? 'TCP' : 'UDP', self::endpoint($ip->src, $src), self::endpoint($ip->dst, $dst));
        }

        return self::flow("IP/{$ip->protocol}", $ip->src, $ip->dst);
    }

    /**
     * Для графиков разговора: направление (0 — от меньшего по записи конца к большему) и номера TCP.
     *
     * @return array{direction?: int, tcp?: array{seq: int, ack: ?int, len: int}}
     */
    private function details(Ipv4|Ipv6 $ip): array
    {
        if (!in_array($ip->protocol, [Ipv4::TCP, Ipv4::UDP], true) || strlen($ip->payload) < 4) {
            return [];
        }
        ['src' => $src, 'dst' => $dst] = unpack('nsrc/ndst', $ip->payload);
        $details = ['direction' => strcmp(self::endpoint($ip->src, $src), self::endpoint($ip->dst, $dst)) <= 0 ? 0 : 1];
        if ($this->tcp !== null) {
            $details['tcp'] = $this->tcp;
        }

        return $details;
    }

    /** Адрес и порт; IPv6 — в квадратных скобках, как в URL. */
    private static function endpoint(string $ip, int $port): string
    {
        return Ip6::is($ip) ? "[$ip]:$port" : "$ip:$port";
    }

    private static function flow(string $protocol, string $a, string $b): string
    {
        $ends = [$a, $b];
        sort($ends);

        return "$protocol {$ends[0]} ⇄ {$ends[1]}";
    }
}
