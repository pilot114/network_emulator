<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net\Congestion;

/** TCP Tahoe (1988): медленный старт и избежание перегрузки; любая потеря — окно в один сегмент. */
final class Tahoe extends CongestionControl
{
    public function name(): string
    {
        return 'Tahoe';
    }

    public function onAck(int $acked, float $now, ?float $rtt, ?float $rate, int $inflight): void
    {
        if ($this->cwnd < $this->ssthresh) {
            $this->slowStart($acked);
        } else {
            $this->cwnd += max(1, intdiv($this->mss * $acked, $this->cwnd));
        }
    }

    public function onCongestion(float $now, int $inflight): void
    {
        $this->onTimeout($inflight);
    }

    public function fastRecovery(): bool
    {
        return false;
    }
}
