<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Proto\Igmp;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Rtp;

/**
 * Зритель IPTV: вступает в группу (IGMP Membership Report, дважды, как велит IGMPv2), смотрит
 * заданное время и выходит (Leave). На запросы маршрутизатора отвечает отчётами о членстве.
 * Итог: задержка до первого пакета, потери по номерам RTP, джиттер.
 */
final class IptvClient
{
    /** @var \WeakMap<IpNode, array<string, self>> зрители узла по группам */
    private static ?\WeakMap $viewers = null;

    private ?float $firstAt = null;
    private ?int $firstSequence = null;
    private int $lastSequence = 0;
    private int $received = 0;
    private int $firstTimestamp = 0;
    private ?float $lastTransit = null;
    private float $jitter = 0.0;
    private float $joinedAt = 0.0;

    public static function run(IpNode $node, string $group, int $seconds): void
    {
        self::$viewers ??= new \WeakMap();
        if (!isset(self::$viewers[$node])) {
            self::$viewers[$node] = [];
            $node->ipListen(Igmp::PROTOCOL, static fn(Ipv4 $packet, Port $port) => self::query($node, Igmp::decode($packet->payload)));
            $node->udpBind(StreamServer::PORT, static function (string $src, int $srcPort, string $payload, ?Port $port, Ipv4 $packet) use ($node): void {
                (self::$viewers[$node][$packet->dst] ?? null)?->receive($payload);
            });
        }
        if (isset(self::$viewers[$node][$group])) {
            return;
        }
        $viewer = new self($node, $group, $seconds);
        $viewers = self::$viewers[$node];
        $viewers[$group] = $viewer;
        self::$viewers[$node] = $viewers;
        $viewer->join();
    }

    private function __construct(private readonly IpNode $node, private readonly string $group, private readonly int $seconds)
    {
    }

    private function join(): void
    {
        $this->joinedAt = $this->node->sim->now();
        $this->node->joinGroup($this->group);
        $this->node->log("IPTV: вступаем в группу {$this->group}");
        $this->report();
        $this->node->sim->after(1.0, $this->report(...)); // повтор незапрошенного отчёта
        $this->node->sim->after($this->seconds, $this->leave(...));
    }

    private function report(): void
    {
        if (isset(self::$viewers[$this->node][$this->group])) {
            $this->send(Igmp::REPORT, $this->group);
        }
    }

    /** Запрос маршрутизатора: отчёт о каждой своей группе (или о запрошенной) через случайную задержку. */
    private static function query(IpNode $node, Igmp $query): void
    {
        if ($query->type !== Igmp::QUERY) {
            return;
        }
        foreach (self::$viewers[$node] ?? [] as $group => $viewer) {
            if ($query->group === '0.0.0.0' || $query->group === $group) {
                $node->sim->after($node->sim->rng->getFloat(0, $query->maxResponse / 10), $viewer->report(...), background: true);
            }
        }
    }

    private function leave(): void
    {
        $viewers = self::$viewers[$this->node];
        unset($viewers[$this->group]);
        self::$viewers[$this->node] = $viewers;
        $this->node->leaveGroup($this->group);
        $this->send(Igmp::LEAVE, Igmp::ALL_ROUTERS);
        if ($this->received === 0) {
            $this->node->log("IPTV {$this->group}: за {$this->seconds} с не пришло ни одного пакета");

            return;
        }
        $expected = (($this->lastSequence - $this->firstSequence) & 0xFFFF) + 1;
        $this->node->log(sprintf(
            'IPTV %s: первый пакет через %.3f с после вступления, получено %d из %d (потери %.1f%%), джиттер %.3f мс',
            $this->group,
            $this->firstAt - $this->joinedAt,
            $this->received,
            $expected,
            100 * max(0, $expected - $this->received) / $expected,
            $this->jitter / StreamServer::CLOCK * 1000,
        ));
    }

    private function receive(string $payload): void
    {
        $packet = Rtp::decode($payload);
        $now = $this->node->sim->now();
        if ($this->firstAt === null) {
            $this->firstAt = $now;
            $this->firstSequence = $packet->sequence;
            $this->firstTimestamp = $packet->timestamp;
        }
        $transit = $now * StreamServer::CLOCK - (($packet->timestamp - $this->firstTimestamp) & 0xFFFFFFFF);
        if ($this->lastTransit !== null) {
            $this->jitter += (abs($transit - $this->lastTransit) - $this->jitter) / 16;
        }
        $this->lastTransit = $transit;
        $this->lastSequence = $packet->sequence;
        $this->received++;
    }

    private function send(int $type, string $dst): void
    {
        $this->node->sendIpOn($this->node->ports[0], $dst, Igmp::PROTOCOL, (new Igmp($type, $this->group))->encode());
    }
}
