<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net\Congestion;

/**
 * NewReno (RFC 5681, 6582): при потере окно уменьшается вдвое, а не до одного сегмента;
 * затем растёт на сегмент за RTT (AIMD).
 */
final class NewReno extends CongestionControl
{
    public function name(): string
    {
        return 'NewReno';
    }

    public function onAck(int $acked, float $now, ?float $rtt, ?float $rate, int $inflight): void
    {
        if ($this->cwnd < $this->ssthresh) {
            $acked = $this->slowStart($acked);
        }
        if ($acked > 0 && $this->cwnd >= $this->ssthresh) {
            $this->cwnd += max(1, intdiv($this->mss * $acked, $this->cwnd));
        }
    }
}
