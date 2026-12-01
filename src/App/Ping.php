<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Dns;
use Oleg\NetworkEmulator\Proto\Icmp;
use Oleg\NetworkEmulator\Proto\Icmp6;
use Oleg\NetworkEmulator\Proto\Ip6;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Ipv6;

/** ping: ICMP (или ICMPv6) echo request раз в секунду, итоговая статистика потерь и RTT. */
final class Ping
{
    private const INTERVAL = 1.0;
    private const WAIT = 2.0;

    private readonly int $id;
    private readonly int $listener;
    /** @var array<int, float> seq → время отправки */
    private array $sent = [];
    /** @var array<int, float> seq → RTT */
    private array $rtt = [];

    /**
     * @param bool $ipv6 искать адрес AAAA (ping -6)
     * @param int $size байт данных в запросе (ping -s); больше MTU — пакет фрагментируется
     */
    public static function run(IpNode $node, string $target, int $count, bool $ipv6 = false, int $size = 56): void
    {
        DnsClient::resolve($node, $target, static function (?string $address, ?string $error) use ($node, $target, $count, $size): void {
            if ($address === null) {
                $node->log("ping $target: $error");
            } elseif ($node->sourceAddressFor($address) === null) {
                $node->log("ping $target: нет маршрута до $address" . (Ip6::is($address) && !$node->v6->hasGlobal() ? ' — у узла нет адреса IPv6' : ''));
            } else {
                (new self($node, $target, $count, $address, $size))->sendEcho(1);
            }
        }, $ipv6 ? Dns::TYPE_AAAA : Dns::TYPE_A);
    }

    private function __construct(
        private readonly IpNode $node,
        private readonly string $target,
        private readonly int $count,
        private readonly string $address,
        private readonly int $size,
    ) {
        $this->id = $node->sim->rng->getInt(1, 0xFFFF);
        $this->listener = $node->icmpListen($this->receive(...));
        $node->log("ping $target ($address), запросов: $count" . ($size !== 56 ? ", данных: $size байт" : ''));
    }

    private function sendEcho(int $seq): void
    {
        $this->sent[$seq] = $this->node->sim->now();
        // по умолчанию 56 байт данных, как у ping
        $data = substr(str_repeat(implode('', array_map(chr(...), range(0x10, 0x47))), intdiv($this->size, 56) + 1), 0, $this->size);
        $this->node->icmpSend($this->address, Ip6::is($this->address)
            ? Icmp6::echo(Icmp6::ECHO_REQUEST, $this->id, $seq, $data)
            : Icmp::echo(Icmp::ECHO_REQUEST, $this->id, $seq, $data));
        if ($seq < $this->count) {
            $this->node->sim->after(self::INTERVAL, fn() => $this->sendEcho($seq + 1));
        } else {
            $this->node->sim->after(self::WAIT, $this->finish(...));
        }
    }

    private function receive(Ipv4|Ipv6 $packet, Icmp|Icmp6 $icmp): void
    {
        if ($icmp->isEchoReply() && $icmp->id() === $this->id) {
            $seq = $icmp->seq();
            if (isset($this->sent[$seq]) && !isset($this->rtt[$seq])) {
                $this->rtt[$seq] = $this->node->sim->now() - $this->sent[$seq];
                $this->node->log(sprintf(
                    'ping %s: ответ от %s icmp_seq=%d ttl=%d время=%.3f мс',
                    $this->target,
                    $packet->src,
                    $seq,
                    $packet->ttl,
                    $this->rtt[$seq] * 1000,
                ));
            }

            return;
        }
        if ($icmp->isError()) {
            $original = $icmp->original();
            $protocol = $original instanceof Ipv6 ? Ipv6::ICMP : Ipv4::ICMP;
            if ($original->protocol === $protocol && $original->dst === $this->address && strlen($original->payload) >= 8) {
                $echo = $original instanceof Ipv6 ? Icmp6::decode($original->payload) : Icmp::decode($original->payload);
                if ($echo->id() === $this->id) {
                    $this->node->log("ping {$this->target}: icmp_seq={$echo->seq()} — {$packet->src} сообщает: {$icmp->errorText()}");
                }
            }
        }
    }

    private function finish(): void
    {
        $this->node->icmpUnlisten($this->listener);
        $received = count($this->rtt);
        $summary = sprintf(
            'ping %s: отправлено %d, получено %d, потери %d%%',
            $this->target,
            $this->count,
            $received,
            (int) round(100 * ($this->count - $received) / $this->count),
        );
        if ($received > 0) {
            $summary .= sprintf(
                ', rtt мин/сред/макс = %.3f/%.3f/%.3f мс',
                min($this->rtt) * 1000,
                array_sum($this->rtt) / $received * 1000,
                max($this->rtt) * 1000,
            );
        }
        $this->node->log($summary);
    }
}
