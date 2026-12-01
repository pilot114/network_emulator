<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Dns;
use Oleg\NetworkEmulator\Proto\Icmp;
use Oleg\NetworkEmulator\Proto\Icmp6;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Ipv6;

/**
 * traceroute в стиле Unix: UDP-зонды на порты 33434+TTL с растущим TTL.
 * Маршрутизаторы отвечают ICMP time exceeded, цель — ICMP port unreachable.
 */
final class Traceroute
{
    private const MAX_HOPS = 30;
    private const BASE_PORT = 33434;
    private const TIMEOUT = 2.0;

    private readonly int $port;
    private readonly int $listener;
    private int $ttl = 0;
    /** Номер текущего зонда: таймаут старого зонда игнорируется. */
    private int $probe = 0;
    private float $sentAt = 0.0;

    /** @param bool $ipv6 искать адрес AAAA (traceroute -6) */
    public static function run(IpNode $node, string $target, bool $ipv6 = false): void
    {
        DnsClient::resolve($node, $target, static function (?string $address, ?string $error) use ($node, $target): void {
            if ($address === null) {
                $node->log("traceroute $target: $error");
            } else {
                (new self($node, $target, $address))->nextHop();
            }
        }, $ipv6 ? Dns::TYPE_AAAA : Dns::TYPE_A);
    }

    private function __construct(
        private readonly IpNode $node,
        private readonly string $target,
        private readonly string $address,
    ) {
        $this->port = $node->ephemeralPort();
        $this->listener = $node->icmpListen($this->receive(...));
        $node->log(sprintf('traceroute %s (%s), не более %d хопов', $target, $address, self::MAX_HOPS));
    }

    private function nextHop(): void
    {
        if (++$this->ttl > self::MAX_HOPS) {
            $this->finish('цель не достигнута');

            return;
        }
        $probe = ++$this->probe;
        $this->sentAt = $this->node->sim->now();
        $this->node->udpSend($this->port, $this->address, self::BASE_PORT + $this->ttl, str_repeat("\0", 32), $this->ttl);
        $this->node->sim->after(self::TIMEOUT, function () use ($probe): void {
            if ($probe === $this->probe) {
                $this->node->log(sprintf('traceroute %s: %2d  *', $this->target, $this->ttl));
                $this->nextHop();
            }
        });
    }

    private function receive(Ipv4|Ipv6 $packet, Icmp|Icmp6 $icmp): void
    {
        if (!$icmp->isError()) {
            return;
        }
        $original = $icmp->original();
        if ($original->protocol !== Ipv4::UDP || $original->dst !== $this->address || strlen($original->payload) < 4) {
            return;
        }
        ['src' => $src, 'dst' => $dst] = unpack('nsrc/ndst', $original->payload);
        if ($src !== $this->port || $dst !== self::BASE_PORT + $this->ttl) {
            return; // ответ на устаревший зонд
        }
        $this->probe++;
        $reached = $icmp->isPortUnreachable();
        $this->node->log(sprintf(
            'traceroute %s: %2d  %s  %.3f мс%s',
            $this->target,
            $this->ttl,
            $packet->src,
            ($this->node->sim->now() - $this->sentAt) * 1000,
            !$icmp->isTimeExceeded() && !$reached ? "  !{$icmp->errorText()}" : '',
        ));
        if ($icmp->isTimeExceeded()) {
            $this->nextHop();
        } else {
            $this->finish($reached ? "цель достигнута, хопов: {$this->ttl}" : 'цель недостижима');
        }
    }

    private function finish(string $result): void
    {
        $this->node->icmpUnlisten($this->listener);
        $this->node->log("traceroute {$this->target}: $result");
    }
}
