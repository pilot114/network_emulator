<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

/**
 * Один кадр на канале: доставленный (возможно, искажённым) или отброшенный очередью передатчика.
 * Время доставки — момент события; здесь — то, что нужно для дампа и анимации.
 */
final class Transmission
{
    /**
     * @param float $inFlight от начала передачи до доставки, с (сериализация, распространение, джиттер)
     * @param float $queued сколько кадр ждал в очереди передатчика, с
     * @param int $ahead сколько кадров было в очереди перед ним
     * @param ?int $flippedBit искажённый помехами бит — получатель отбросит кадр по FCS
     * @param ?string $dropped причина отбрасывания очередью (drop-tail, RED, CoDel) — кадр не передавался
     * @param ?string $collision кадр разрушен столкновением в общей среде
     */
    public function __construct(
        public readonly Link $link,
        public readonly Port $from,
        public readonly string $frame,
        public readonly float $inFlight = 0.0,
        public readonly float $queued = 0.0,
        public readonly int $ahead = 0,
        public readonly ?int $flippedBit = null,
        public readonly ?string $dropped = null,
        public readonly bool $collision = false,
    ) {
    }

    public function to(): Port
    {
        return $this->link->other($this->from);
    }

    /** Кадр не дошёл до получателя. */
    public function lost(): bool
    {
        return $this->flippedBit !== null || $this->dropped !== null || $this->collision;
    }

    /** Байты кадра до искажения — их и описываем. */
    public function original(): string
    {
        return $this->flippedBit === null ? $this->frame : Link::flipBit($this->frame, $this->flippedBit);
    }
}
