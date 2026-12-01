<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\MpegTs;
use Oleg\NetworkEmulator\Proto\Rtp;

/**
 * Живая трансляция (IPTV): по запросу «PLAY <секунды>» на UDP-порт 5004 сервер шлёт клиенту
 * RTP-поток MPEG-TS с постоянным битрейтом. Потерянные пакеты не повторяются.
 */
final class StreamServer
{
    public const PORT = 5004;
    public const BITRATE = 2_000_000;
    public const MAX_SECONDS = 600;
    /** Семь пакетов MPEG-TS в одном RTP-пакете — как в IPTV. */
    private const PAYLOAD_SIZE = 7 * MpegTs::PACKET_SIZE;
    /** Частота RTP-часов для видео, Гц. */
    public const CLOCK = 90_000;

    /** @var array<string, true> клиенты, которым уже идёт трансляция */
    private array $sessions = [];

    public static function install(IpNode $node): void
    {
        $node->udpBind(self::PORT, (new self($node))->receive(...));
    }

    /** Интервал между RTP-пакетами, с. */
    public static function interval(): float
    {
        return (Rtp::HEADER_SIZE + self::PAYLOAD_SIZE) * 8 / self::BITRATE;
    }

    public static function packetsFor(int $seconds): int
    {
        return (int) ceil($seconds / self::interval());
    }

    private function __construct(private readonly IpNode $node)
    {
    }

    private function receive(string $client, int $port, string $request): void
    {
        $key = "$client:$port";
        if (!preg_match('/^PLAY (\d{1,4})$/', $request, $m) || (int) $m[1] < 1 || (int) $m[1] > self::MAX_SECONDS || isset($this->sessions[$key])) {
            return; // повтор запроса во время трансляции или мусор
        }
        $this->sessions[$key] = true;
        $rng = $this->node->sim->rng;
        $first = new Rtp(Rtp::PAYLOAD_MP2T, $rng->getInt(0, 0xFFFF), $rng->getInt(0, 0x7FFFFFFF), $rng->getInt(1, 0x7FFFFFFF), MpegTs::stream(self::PAYLOAD_SIZE));
        $this->node->log(sprintf('трансляция для %s: %d с, %.1f Мбит/с', $key, (int) $m[1], self::BITRATE / 1e6));
        $this->send($client, $port, $first, 0, self::packetsFor((int) $m[1]));
    }

    private function send(string $client, int $port, Rtp $first, int $n, int $count): void
    {
        $packet = new Rtp(
            $first->payloadType,
            $first->sequence + $n,
            $first->timestamp + (int) round($n * self::interval() * self::CLOCK),
            $first->ssrc,
            $first->payload,
        );
        $this->node->udpSend(self::PORT, $client, $port, $packet->encode());
        if ($n + 1 < $count) {
            $this->node->sim->after(self::interval(), fn() => $this->send($client, $port, $first, $n + 1, $count));
        } else {
            unset($this->sessions["$client:$port"]);
        }
    }
}
