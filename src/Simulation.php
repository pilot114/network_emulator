<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Oleg\NetworkEmulator\Net\Transmission;
use Random\Engine\Mt19937;
use Random\Randomizer;

/**
 * Дискретно-событийная модель: модельное время, очередь событий, детерминированный ГСЧ.
 *
 * События бывают обычные и фоновые. Фоновые — периодические таймеры протоколов (hello OSPF,
 * обновления RIP, BPDU): они выполняются наравне с остальными, но не продлевают моделирование.
 * Без явного срока моделирование заканчивается, когда не осталось обычных событий.
 */
final class Simulation
{
    public readonly Randomizer $rng;
    public ?PcapngWriter $dump = null;
    private readonly \SplPriorityQueue $events;
    /** Порядковый номер события: при равном времени события выполняются в порядке планирования. */
    private int $sequence = 0;
    private int $foreground = 0;
    private float $now = 0.0;

    /** @param ?ConsoleView $view null — сеть только собирается, без вывода */
    public function __construct(int $seed, private readonly ?ConsoleView $view = null)
    {
        $this->rng = new Randomizer(new Mt19937($seed));
        $this->events = new \SplPriorityQueue();
        $this->events->setExtractFlags(\SplPriorityQueue::EXTR_BOTH);
    }

    public function now(): float
    {
        return $this->now;
    }

    public function at(float $time, \Closure $action, bool $background = false): void
    {
        $this->events->insert([$action, $background], [-$time, -$this->sequence++]);
        if (!$background) {
            $this->foreground++;
        }
    }

    public function after(float $delay, \Closure $action, bool $background = false): void
    {
        $this->at($this->now + $delay, $action, $background);
    }

    /**
     * Выполняет события по порядку времени.
     *
     * @param ?float $until срок моделирования: до него выполняются и фоновые события; null — пока есть обычные
     */
    public function run(?float $until = null): void
    {
        while (!$this->events->isEmpty() && ($until !== null || $this->foreground > 0)) {
            ['data' => [$action, $background], 'priority' => [$time]] = $this->events->top();
            if ($until !== null && -$time > $until) {
                break;
            }
            $this->events->extract();
            $this->now = -$time;
            if (!$background) {
                $this->foreground--;
            }
            $action();
        }
        if ($until !== null) {
            $this->now = max($this->now, $until);
        }
    }

    /** Кадр прошёл по каналу или отброшен очередью. */
    public function frame(Transmission $transmission): void
    {
        $this->view?->frame($this->now, $transmission);
        $this->dump?->write($this->now, $transmission);
    }

    /** Ключи TLS в формате SSLKEYLOGFILE: в дамп, чтобы Wireshark расшифровал трафик. */
    public function secret(string $keylog): void
    {
        $this->dump?->secrets($keylog);
    }

    /** @param string $source имя узла или канала */
    public function log(string $source, string $message): void
    {
        $this->view?->log($this->now, $source, $message);
    }
}
