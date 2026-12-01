<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

/**
 * Настройки TCP узла (поле tcp в описании): алгоритм управления перегрузкой и опции.
 * По умолчанию — как в Linux: CUBIC, SACK, масштабирование окна, метки времени,
 * отложенные подтверждения и алгоритм Нейгла.
 */
final class TcpSettings
{
    public const CONGESTION = ['tahoe', 'newreno', 'cubic', 'bbr'];

    public function __construct(
        public readonly string $congestion = 'cubic',
        public readonly bool $sack = true,
        public readonly bool $windowScale = true,
        public readonly bool $timestamps = true,
        public readonly bool $delayedAck = true,
        public readonly bool $nagle = true,
    ) {
    }

    public function describe(): string
    {
        $options = array_keys(array_filter([
            'SACK' => $this->sack, 'масштаб окна' => $this->windowScale, 'метки времени' => $this->timestamps,
            'отложенный ACK' => $this->delayedAck, 'Нейгл' => $this->nagle,
        ]));

        return 'TCP: ' . match ($this->congestion) {
            'tahoe' => 'Tahoe',
            'newreno' => 'NewReno',
            'cubic' => 'CUBIC',
            'bbr' => 'BBR',
        } . ($options === [] ? ', без опций' : ', ' . implode(', ', $options));
    }
}
