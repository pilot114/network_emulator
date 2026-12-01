<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net\Congestion;

/**
 * BBR v1 (Cardwell et al., 2016): модель канала вместо реакции на потери. Отслеживает пропускную
 * способность узкого места BtlBw (максимум скорости доставки за 10 RTT) и минимальное время в пути
 * RTprop (за 10 с). Шлёт с темпом pacing_gain·BtlBw, держа в сети не больше cwnd_gain·BDP.
 *
 * Фазы: STARTUP (gain 2.89, пока полоса растёт) → DRAIN (сливает очередь, созданную при старте) →
 * PROBE_BW (цикл 1.25, 0.75, 1×6: зондирование полосы и опустошение очереди) и раз в 10 с PROBE_RTT
 * (окно 4 сегмента на 200 мс, чтобы измерить RTprop без очереди). Потери почти не влияют на темп.
 */
final class Bbr extends CongestionControl
{
    private const HIGH_GAIN = 2.885;
    private const CYCLE = [1.25, 0.75, 1, 1, 1, 1, 1, 1];
    private const BW_WINDOW = 10;
    private const RTPROP_WINDOW = 10.0;
    private const PROBE_RTT_TIME = 0.2;

    private string $state = 'STARTUP';
    /** @var list<array{round: int, bw: float}> */
    private array $bwSamples = [];
    private ?float $rtProp = null;
    private float $rtPropStamp = 0.0;
    private int $round = 0;
    private int $delivered = 0;
    private int $roundEnd = 0;
    private float $fullBw = 0.0;
    private int $fullBwRounds = 0;
    private int $cycleIndex = 2;
    private float $cycleStart = 0.0;
    private float $probeRttDone = 0.0;
    private float $pacingGain = self::HIGH_GAIN;
    private float $cwndGain = self::HIGH_GAIN;

    public function name(): string
    {
        return 'BBR';
    }

    public function onAck(int $acked, float $now, ?float $rtt, ?float $rate, int $inflight): void
    {
        $this->update($acked, $now, $rtt, $rate, $inflight);
    }

    /** Потеря не меняет модель — BBR лишь повторяет данные. */
    public function onCongestion(float $now, int $inflight): void
    {
    }

    public function onRecoveryExit(): void
    {
    }

    public function onTimeout(int $inflight): void
    {
        $this->cwnd = 4 * $this->mss;
    }

    public function pacingRate(): ?float
    {
        $bw = $this->btlBw();
        if ($bw === null) {
            return $this->rtProp === null ? null : self::HIGH_GAIN * $this->cwnd / max($this->rtProp, 1e-4);
        }

        return $this->pacingGain * $bw;
    }

    public function describe(): string
    {
        $bw = $this->btlBw();

        return sprintf(
            '%s, BtlBw %s, RTprop %s',
            $this->state,
            $bw === null ? '?' : sprintf('%.2f Мбит/с', $bw * 8 / 1e6),
            $this->rtProp === null ? '?' : sprintf('%.3f мс', $this->rtProp * 1000),
        );
    }

    private function update(int $acked, float $now, ?float $rtt, ?float $rate, int $inflight): void
    {
        $this->delivered += $acked;
        if ($this->delivered >= $this->roundEnd) {
            $this->round++;
            $this->roundEnd = $this->delivered + $inflight;
            $this->checkFullBandwidth();
        }
        if ($rate !== null) {
            $this->bwSamples[] = ['round' => $this->round, 'bw' => $rate];
            $this->bwSamples = array_values(array_filter($this->bwSamples, fn(array $s) => $s['round'] > $this->round - self::BW_WINDOW));
        }
        $rtPropExpired = $now - $this->rtPropStamp > self::RTPROP_WINDOW;
        if ($rtt !== null && ($this->rtProp === null || $rtt <= $this->rtProp || $rtPropExpired)) {
            $this->rtProp = $rtt;
            $this->rtPropStamp = $now;
        }
        $bdp = $this->bdp();
        match ($this->state) {
            'STARTUP' => null,
            'DRAIN' => $bdp !== null && $inflight <= $bdp ? $this->enterProbeBw($now) : null,
            'PROBE_BW' => $this->advanceCycle($now, $inflight),
            'PROBE_RTT' => $now >= $this->probeRttDone ? $this->enterProbeBw($now) : null,
        };
        if ($rtPropExpired && $this->state === 'PROBE_BW') {
            $this->state = 'PROBE_RTT';
            $this->pacingGain = $this->cwndGain = 1.0;
            $this->probeRttDone = $now + max(self::PROBE_RTT_TIME, $this->rtProp ?? 0.0);
        }
        if ($this->state === 'PROBE_RTT') {
            $this->cwnd = 4 * $this->mss;

            return;
        }
        if ($bdp !== null) {
            // cwnd = gain·BDP плюс запас на пачки ACK; не меньше 4 сегментов
            $this->cwnd = (int) max(4 * $this->mss, $this->cwndGain * $bdp + 3 * $this->mss);
        } elseif ($this->state === 'STARTUP') {
            $this->cwnd += $acked;
        }
    }

    /** Полоса перестала расти на 25 % три раунда подряд — канал заполнен. */
    private function checkFullBandwidth(): void
    {
        if ($this->state !== 'STARTUP' || ($bw = $this->btlBw()) === null) {
            return;
        }
        if ($bw >= $this->fullBw * 1.25) {
            $this->fullBw = $bw;
            $this->fullBwRounds = 0;

            return;
        }
        if (++$this->fullBwRounds >= 3) {
            $this->state = 'DRAIN';
            $this->pacingGain = 1 / self::HIGH_GAIN;
            $this->cwndGain = self::HIGH_GAIN;
        }
    }

    private function enterProbeBw(float $now): void
    {
        $this->state = 'PROBE_BW';
        $this->cwndGain = 2.0;
        $this->cycleIndex = 2;
        $this->cycleStart = $now;
        $this->pacingGain = self::CYCLE[$this->cycleIndex];
    }

    private function advanceCycle(float $now, int $inflight): void
    {
        if ($now - $this->cycleStart < ($this->rtProp ?? 0.0)) {
            return;
        }
        $this->cycleIndex = ($this->cycleIndex + 1) % count(self::CYCLE);
        $this->cycleStart = $now;
        $this->pacingGain = self::CYCLE[$this->cycleIndex];
    }

    private function btlBw(): ?float
    {
        return $this->bwSamples === [] ? null : max(array_column($this->bwSamples, 'bw'));
    }

    private function bdp(): ?float
    {
        $bw = $this->btlBw();

        return $bw === null || $this->rtProp === null ? null : $bw * $this->rtProp;
    }
}
