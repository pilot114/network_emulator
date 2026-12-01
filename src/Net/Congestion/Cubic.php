<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net\Congestion;

/**
 * CUBIC (RFC 9438), алгоритм по умолчанию в Linux: после потери окно уменьшается до 0.7 и растёт
 * по кубической кривой от времени — быстро вдали от прежнего максимума W_max и плавно возле него.
 * Не медленнее Reno (Reno-friendly region). Быстрая сходимость: если потеря случилась раньше
 * прежнего максимума, W_max занижается, чтобы уступить полосу новым потокам.
 *
 * HyStart (как в Linux): медленный старт заканчивается раньше потери, когда RTT в раунде заметно
 * вырос относительно минимального — очередь начала расти, и удвоение окна дальше только переполнит её.
 */
final class Cubic extends CongestionControl
{
    private const C = 0.4;
    private const BETA = 0.7;

    /** Окна в сегментах. */
    private float $wMax = 0.0;
    private float $k = 0.0;
    private float $origin = 0.0;
    private float $wEst = 0.0;
    private ?float $epoch = null;
    private ?float $minRtt = null;
    /** HyStart: начало раунда (≈ RTT), минимальный RTT в раунде и число замеров. */
    private float $roundStart = 0.0;
    private ?float $roundMin = null;
    private int $roundSamples = 0;

    public function name(): string
    {
        return 'CUBIC';
    }

    public function onAck(int $acked, float $now, ?float $rtt, ?float $rate, int $inflight): void
    {
        if ($rtt !== null) {
            $this->minRtt = min($this->minRtt ?? $rtt, $rtt);
        }
        if ($this->cwnd < $this->ssthresh) {
            if ($rtt !== null && $this->delayIncreased($now, $rtt)) {
                $this->ssthresh = $this->cwnd; // HyStart: очередь растёт — дальше без удвоения
            } else {
                $acked = $this->slowStart($acked);
                if ($acked === 0) {
                    return;
                }
            }
        }
        $cwnd = $this->cwnd / $this->mss;
        if ($this->epoch === null) {
            $this->epoch = $now;
            if ($cwnd < $this->wMax) {
                $this->k = (($this->wMax - $cwnd) / self::C) ** (1 / 3);
                $this->origin = $this->wMax;
            } else {
                $this->k = 0.0;
                $this->origin = $cwnd;
            }
            $this->wEst = $cwnd;
        }
        $t = $now - $this->epoch + ($this->minRtt ?? 0.0);
        $target = $this->origin + self::C * ($t - $this->k) ** 3;
        // оценка Reno: на сколько выросло бы окно у стандартного TCP
        $this->wEst += 3 * (1 - self::BETA) / (1 + self::BETA) * ($acked / $this->mss) / $cwnd;
        $target = max($target, $this->wEst);
        $target = min($target, 1.5 * $cwnd); // не больше чем в полтора раза за RTT
        if ($target > $cwnd) {
            $this->cwnd += (int) max(1, round($this->mss * ($target - $cwnd) / $cwnd * ($acked / $this->mss)));
        } else {
            $this->cwnd += max(1, intdiv($acked * $this->mss, 100 * $this->cwnd)); // плато у W_max
        }
    }

    /** RTT нового раунда больше минимального на 1/8 (от 4 до 16 мс) — признак растущей очереди. */
    private function delayIncreased(float $now, float $rtt): bool
    {
        if ($this->minRtt === null || $now - $this->roundStart > $this->minRtt) {
            $this->roundStart = $now;
            $this->roundMin = null;
            $this->roundSamples = 0;
        }
        $this->roundMin = min($this->roundMin ?? $rtt, $rtt);
        if (++$this->roundSamples < 8 || $this->cwnd < 16 * $this->mss) {
            return false;
        }
        $threshold = min(max(($this->minRtt ?? $rtt) / 8, 0.004), 0.016);

        return $this->roundMin >= ($this->minRtt ?? $rtt) + $threshold;
    }

    public function onCongestion(float $now, int $inflight): void
    {
        $cwnd = $this->cwnd / $this->mss;
        $this->wMax = $cwnd < $this->wMax ? $cwnd * (1 + self::BETA) / 2 : $cwnd; // быстрая сходимость
        $this->ssthresh = max((int) round($this->cwnd * self::BETA), 2 * $this->mss);
        $this->cwnd = $this->ssthresh;
        $this->epoch = null;
    }

    public function onTimeout(int $inflight): void
    {
        $this->wMax = $this->cwnd / $this->mss;
        parent::onTimeout($inflight);
        $this->ssthresh = max((int) round($this->wMax * $this->mss * self::BETA), 2 * $this->mss);
        $this->epoch = null;
    }

    public function describe(): string
    {
        return parent::describe() . sprintf(', W_max %.0f сегм.', $this->wMax);
    }
}
