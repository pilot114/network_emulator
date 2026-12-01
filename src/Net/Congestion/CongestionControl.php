<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net\Congestion;

/**
 * Управление перегрузкой TCP: окно перегрузки (cwnd, байт) и порог медленного старта.
 * Соединение сообщает о подтверждениях, потерях и таймаутах; алгоритм решает, сколько данных
 * можно держать в сети, а BBR — ещё и с какой скоростью их отправлять (pacing).
 */
abstract class CongestionControl
{
    /** Начальное окно — 10 сегментов (RFC 6928), как в Linux. */
    private const INITIAL_SEGMENTS = 10;

    public int $cwnd;
    public int $ssthresh = PHP_INT_MAX;

    public function __construct(protected readonly int $mss)
    {
        $this->cwnd = self::INITIAL_SEGMENTS * $mss;
    }

    public static function create(string $name, int $mss): self
    {
        return match ($name) {
            'tahoe' => new Tahoe($mss),
            'newreno' => new NewReno($mss),
            'cubic' => new Cubic($mss),
            'bbr' => new Bbr($mss),
        };
    }

    abstract public function name(): string;

    /**
     * Подтверждены новые данные вне восстановления после потерь.
     *
     * @param ?float $rtt время в пути подтверждённого сегмента (без повторов), с
     * @param ?float $rate скорость доставки по этому подтверждению, байт/с
     */
    abstract public function onAck(int $acked, float $now, ?float $rtt, ?float $rate, int $inflight): void;

    /** Потеря обнаружена по дубликатам ACK или SACK: вход в быстрое восстановление. */
    public function onCongestion(float $now, int $inflight): void
    {
        $this->ssthresh = max(intdiv($inflight, 2), 2 * $this->mss);
        $this->cwnd = $this->ssthresh;
    }

    /** Восстановление закончилось: подтверждено всё, что было отправлено до потери. */
    public function onRecoveryExit(): void
    {
        $this->cwnd = $this->ssthresh;
    }

    /** Таймаут ретрансмиссии: всё сначала с одного сегмента. */
    public function onTimeout(int $inflight): void
    {
        $this->ssthresh = max(intdiv($inflight, 2), 2 * $this->mss);
        $this->cwnd = $this->mss;
    }

    /** Быстрое восстановление (NewReno, RFC 6582); без него — повтор с начала окна, как Tahoe. */
    public function fastRecovery(): bool
    {
        return true;
    }

    /** Скорость отправки, байт/с; null — без выдерживания темпа (окно уходит пачкой). */
    public function pacingRate(): ?float
    {
        return null;
    }

    /** Состояние для отчёта: окно в сегментах и т. п. */
    public function describe(): string
    {
        return sprintf('cwnd %d сегм.', intdiv($this->cwnd, $this->mss));
    }

    protected function slowStart(int $acked): int
    {
        // Appropriate Byte Counting (RFC 3465): за ACK не больше двух сегментов
        $grow = min($acked, 2 * $this->mss);
        $this->cwnd += $grow;

        return $acked - $grow;
    }
}
