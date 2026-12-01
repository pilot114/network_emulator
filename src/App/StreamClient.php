<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Rtp;

/** Просмотр живой трансляции: запрос PLAY, приём RTP, итог — потери, джиттер (RFC 3550) и битрейт. */
final class StreamClient
{
    private const RETRY = 1.0;
    private const ATTEMPTS = 3;

    private readonly int $port;
    private int $attempts = 0;
    private int $received = 0;
    private int $bytes = 0;
    private ?float $firstAt = null;
    private float $lastAt = 0.0;
    private int $firstTimestamp = 0;
    private ?float $lastTransit = null;
    /** Межпакетный джиттер в единицах RTP-часов. */
    private float $jitter = 0.0;
    private bool $done = false;

    public static function run(IpNode $node, string $target, int $seconds): void
    {
        DnsClient::resolve($node, $target, static function (?string $address, ?string $error) use ($node, $target, $seconds): void {
            if ($address === null) {
                $node->log("поток с $target: $error");
            } else {
                (new self($node, $target, $address, $seconds))->request();
            }
        });
    }

    private function __construct(
        private readonly IpNode $node,
        private readonly string $target,
        private readonly string $address,
        private readonly int $seconds,
    ) {
        $this->port = $node->ephemeralPort();
        $node->udpBind($this->port, $this->receive(...));
    }

    /** Запрос трансляции; если поток не пошёл — повтор через RETRY. */
    private function request(): void
    {
        if ($this->done || $this->received > 0) {
            return;
        }
        if (++$this->attempts > self::ATTEMPTS) {
            $this->finish();

            return;
        }
        $this->node->udpSend($this->port, $this->address, StreamServer::PORT, "PLAY {$this->seconds}");
        $this->node->sim->after(self::RETRY, $this->request(...));
    }

    private function receive(string $src, int $srcPort, string $payload): void
    {
        if ($this->done || $src !== $this->address || $srcPort !== StreamServer::PORT) {
            return;
        }
        $packet = Rtp::decode($payload);
        $now = $this->node->sim->now();
        if ($this->firstAt === null) {
            $this->firstAt = $now;
            $this->firstTimestamp = $packet->timestamp;
            $this->node->log("поток с {$this->target}: трансляция началась");
            $this->node->sim->after($this->seconds + self::RETRY, $this->finish(...));
        }
        // джиттер по RFC 3550: сглаженное отклонение времени в пути между соседними пакетами
        $transit = $now * StreamServer::CLOCK - (($packet->timestamp - $this->firstTimestamp) & 0xFFFFFFFF);
        if ($this->lastTransit !== null) {
            $this->jitter += (abs($transit - $this->lastTransit) - $this->jitter) / 16;
        }
        $this->lastTransit = $transit;
        $this->received++;
        $this->bytes += strlen($payload);
        $this->lastAt = $now;
    }

    private function finish(): void
    {
        if ($this->done) {
            return;
        }
        $this->done = true;
        $this->node->udpClose($this->port);
        if ($this->received === 0) {
            $this->node->log("поток с {$this->target}: сервер не отвечает");

            return;
        }
        $expected = max($this->received, StreamServer::packetsFor($this->seconds));
        $this->node->log(sprintf(
            'поток с %s: получено %d из %d пакетов (потери %.1f%%), джиттер %.3f мс, %.2f Мбит/с',
            $this->target,
            $this->received,
            $expected,
            100 * ($expected - $this->received) / $expected,
            $this->jitter / StreamServer::CLOCK * 1000,
            $this->lastAt > $this->firstAt ? $this->bytes * 8 / ($this->lastAt - $this->firstAt) / 1e6 : 0,
        ));
    }
}
