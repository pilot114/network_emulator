<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\MpegTs;
use Oleg\NetworkEmulator\Proto\Rtp;
use Oleg\NetworkEmulator\Proto\Udp;

/**
 * Источник IPTV: RTP-поток MPEG-TS на групповой адрес (UDP 5004, TTL 16). Один поток на всех
 * зрителей — копии делают маршрутизаторы по дереву PIM и коммутаторы.
 */
final class MulticastSource
{
    private const TTL = 16;

    public static function run(IpNode $node, string $group, int $seconds): void
    {
        $rng = $node->sim->rng;
        $first = new Rtp(Rtp::PAYLOAD_MP2T, $rng->getInt(0, 0xFFFF), $rng->getInt(0, 0x7FFFFFFF), $rng->getInt(1, 0x7FFFFFFF), MpegTs::stream(7 * MpegTs::PACKET_SIZE));
        $count = StreamServer::packetsFor($seconds);
        $node->log(sprintf('IPTV: вещание в группу %s:%d, %d с, %.1f Мбит/с', $group, StreamServer::PORT, $seconds, StreamServer::BITRATE / 1e6));
        self::send($node, $group, $first, 0, $count);
    }

    private static function send(IpNode $node, string $group, Rtp $first, int $n, int $count): void
    {
        $port = $node->ports[0];
        $packet = new Rtp($first->payloadType, ($first->sequence + $n) & 0xFFFF, $first->timestamp + (int) round($n * StreamServer::interval() * StreamServer::CLOCK), $first->ssrc, $first->payload);
        $node->sendIpOn($port, $group, Ipv4::UDP, (new Udp(StreamServer::PORT, StreamServer::PORT, $packet->encode()))->encode($port->ip, $group), self::TTL);
        if ($n + 1 < $count) {
            $node->sim->after(StreamServer::interval(), static fn() => self::send($node, $group, $first, $n + 1, $count));
        } else {
            $node->log("IPTV: вещание в группу $group окончено, пакетов: $count");
        }
    }
}
