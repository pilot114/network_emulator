<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Wifi;
use Oleg\NetworkEmulator\Simulation;

/**
 * Полнодуплексный канал точка-точка.
 * Время доставки кадра = ожидание в очереди передатчика + сериализация (зависит от скорости
 * направления) + задержка распространения + джиттер (кадры при этом не обгоняют друг друга).
 *
 * Очередь передатчика ограничена (QUEUE_LIMIT кадров, как txqueuelen в Linux). Дисциплины:
 * drop-tail — отбрасывание при переполнении; RED — раннее случайное отбрасывание по средней длине
 * очереди (Floyd, Jacobson, 1993); CoDel — отбрасывание по времени ожидания (RFC 8289).
 * Очередь FIFO с известным временем обслуживания, поэтому момент начала передачи каждого кадра
 * известен уже при постановке в очередь, и решение CoDel «на выходе» принимается сразу.
 *
 * Помехи — вероятность искажения бита (BER); искажённый кадр получатель отбрасывает по FCS.
 * Пачки ошибок — модель Гилберта — Эллиотта: канал переходит в «плохое» состояние с вероятностью
 * p на кадр и возвращается с вероятностью r, в плохом состоянии действует свой BER.
 */
final class Link
{
    /** Скорость передачи по типу среды по умолчанию, бит/с. */
    public const BANDWIDTH = ['fiber' => 1_000_000_000, 'copper' => 100_000_000, 'wireless' => 54_000_000];
    public const QUEUES = ['droptail', 'red', 'codel'];
    public const QUEUE_LIMIT = 1000;
    public const MTU = 1500;
    /** Преамбула и SFD (8), FCS (4), межкадровый интервал (12) — занимают линию, но не попадают в дамп. */
    private const WIRE_OVERHEAD = 24;
    private const RED_WEIGHT = 0.002;
    private const RED_MAX_P = 0.1;
    /** Типичный кадр для оценки простоя очереди в RED, байт. */
    private const RED_MEAN_FRAME = 500;
    private const CODEL_TARGET = 0.005;
    private const CODEL_INTERVAL = 0.1;

    /** Общий эфир беспроводного канала (medium wireless): передачей управляет он. */
    public ?RadioChannel $channel = null;
    /** Туннель (medium gre или ipsec): кадры упаковываются и идут по IP-сети. */
    public ?Tunnel $tunnel = null;
    /** Канал включён (события link_down / link_up); работает, только если включены и оба узла. */
    private bool $enabled = true;
    private bool $up = true;
    /** Меняется при отключении: кадры, бывшие в пути, теряются. */
    private int $generation = 0;
    /** @var array{0: float, 1: float} момент освобождения линии в каждом направлении */
    private array $busyUntil = [0.0, 0.0];
    /** @var array{0: float, 1: float} доставка последнего кадра — джиттер не меняет порядок кадров */
    private array $lastArrival = [0.0, 0.0];
    /** @var array{0: \SplQueue<float>, 1: \SplQueue<float>} моменты начала передачи кадров, ждущих в очереди */
    private array $waiting;
    /** @var array{0: bool, 1: bool} состояние модели Гилберта — Эллиотта: true — «плохое» */
    private array $bad = [false, false];
    /** @var array{0: array{avg: float, count: int}, 1: array{avg: float, count: int}} */
    private array $red = [['avg' => 0.0, 'count' => -1], ['avg' => 0.0, 'count' => -1]];
    /** @var array<int, array{firstAbove: float, dropNext: float, count: int, lastCount: int, dropping: bool}> */
    private array $codel;

    /**
     * @param float $delay задержка распространения, с
     * @param float $noise вероятность искажения одного бита (BER)
     * @param array{0: float, 1: float} $bandwidth скорость a→b и b→a, бит/с
     * @param float $jitter наибольшая случайная добавка к задержке, с
     * @param ?array{p: float, r: float, noise: float} $burst пачки ошибок (Гилберт — Эллиотт)
     */
    public function __construct(
        private readonly Simulation $sim,
        public readonly Port $a,
        public readonly Port $b,
        public readonly string $medium,
        public float $delay,
        public float $noise,
        public array $bandwidth,
        public float $jitter = 0.0,
        public readonly ?array $burst = null,
        public readonly string $queue = 'droptail',
        public readonly int $queueLimit = self::QUEUE_LIMIT,
        public readonly int $mtu = self::MTU,
    ) {
        foreach ([$a, $b] as $port) {
            $port->link = $this;
            foreach ($port->node->ports as $sub) {
                if ($sub->parent === $port) {
                    $sub->link = $this; // подинтерфейсы VLAN работают через тот же канал
                }
            }
        }
        $this->waiting = [new \SplQueue(), new \SplQueue()];
        $this->codel = array_fill(0, 2, ['firstAbove' => 0.0, 'dropNext' => 0.0, 'count' => 0, 'lastCount' => 0, 'dropping' => false]);
    }

    /** Порт на другом конце; для подинтерфейса VLAN — по его физическому порту. */
    public function other(Port $port): Port
    {
        return ($port->parent ?? $port) === $this->a ? $this->b : $this->a;
    }

    public function name(): string
    {
        return "{$this->a->node->name}—{$this->b->node->name}";
    }

    /** Тип канального уровня в дампе: Ethernet или 802.11 для беспроводных каналов. */
    public function linktype(): int
    {
        return match (true) {
            $this->tunnel !== null => Tunnel::LINKTYPE_RAW,
            $this->medium === 'wireless' => Wifi::LINKTYPE,
            default => Ethernet::LINKTYPE,
        };
    }

    public function isUp(): bool
    {
        return $this->up;
    }

    public function describe(): string
    {
        if ($this->tunnel !== null) {
            return $this->tunnel->describe();
        }
        [$ab, $ba] = $this->bandwidth;
        $parts = [
            $this->medium . ' ' . ($ab === $ba ? Format::bandwidth($ab) : Format::bandwidth($ab) . ' / ' . Format::bandwidth($ba) . ' (a→b / b→a)'),
            'задержка ' . round($this->delay * 1000, 3) . ' мс',
        ];
        if ($this->jitter > 0) {
            $parts[] = 'джиттер до ' . round($this->jitter * 1000, 3) . ' мс';
        }
        $parts[] = "BER {$this->noise}";
        if ($this->mtu !== self::MTU) {
            $parts[] = "MTU {$this->mtu}";
        }
        if ($this->burst !== null) {
            $parts[] = "пачки ошибок: p={$this->burst['p']}, r={$this->burst['r']}, BER {$this->burst['noise']}";
        }
        if ($this->queue !== 'droptail' || $this->queueLimit !== self::QUEUE_LIMIT) {
            $parts[] = 'очередь ' . match ($this->queue) {
                'droptail' => 'drop-tail',
                'red' => 'RED',
                'codel' => 'CoDel',
            } . " на {$this->queueLimit} кадров";
        }

        return implode(', ', $parts);
    }

    public function transmit(Port $from, string $frame): void
    {
        if (!$this->up) {
            return; // нет несущей: кадр никуда не уходит
        }
        if ($this->channel !== null) {
            $this->channel->enqueue($this, $from, $frame);

            return;
        }
        if ($this->tunnel !== null) {
            $this->tunnel->send($from, $frame);

            return;
        }
        $direction = $from === $this->a ? 0 : 1;
        $now = $this->sim->now();
        $waiting = $this->waiting[$direction];
        while (!$waiting->isEmpty() && $waiting->bottom() <= $now) {
            $waiting->dequeue();
        }
        $ahead = count($waiting);
        $start = max($now, $this->busyUntil[$direction]);

        $dropped = $ahead >= $this->queueLimit ? 'переполнение (drop-tail)' : ($this->queue === 'red' ? $this->red($direction, $ahead, $now) : null);
        if ($dropped !== null) {
            $this->sim->frame(new Transmission($this, $from, $frame, ahead: $ahead, dropped: $dropped));

            return;
        }
        if ($start > $now) {
            $waiting->enqueue($start);
        }
        if ($this->queue === 'codel' && $this->codel($direction, $start, $start - $now)) {
            // кадр дождётся своей очереди и будет отброшен на выходе, не заняв линию
            $generation = $this->generation;
            $this->sim->at($start, function () use ($generation, $from, $frame, $start, $now, $ahead): void {
                if ($generation === $this->generation) {
                    $this->sim->frame(new Transmission($this, $from, $frame, queued: $start - $now, ahead: $ahead, dropped: 'CoDel'));
                }
            });

            return;
        }

        $end = $start + $this->serializationTime(strlen($frame), $direction);
        $this->busyUntil[$direction] = $end;
        $flippedBit = $this->corruption($direction, strlen($frame));
        if ($flippedBit !== null) {
            $frame = self::flipBit($frame, $flippedBit);
        }
        $arrival = $end + $this->delay + ($this->jitter > 0 ? $this->sim->rng->getFloat(0, $this->jitter) : 0.0);
        $arrival = $this->lastArrival[$direction] = max($arrival, $this->lastArrival[$direction]);

        $to = $this->other($from);
        $transmission = new Transmission($this, $from, $frame, $arrival - $start, $start - $now, $ahead, $flippedBit);
        $generation = $this->generation;
        $this->sim->at($arrival, function () use ($transmission, $to, $generation): void {
            if ($generation !== $this->generation) {
                return; // канал отключился, пока кадр был в пути
            }
            $this->sim->frame($transmission);
            if ($transmission->flippedBit === null) {
                $to->node->receive($to, $transmission->frame);
            }
        });
    }

    /** Время передачи кадра в линию, с. */
    public function serializationTime(int $frameLength, int $direction = 0): float
    {
        return ($frameLength + self::WIRE_OVERHEAD) * 8 / $this->bandwidth[$direction];
    }

    /** Событие link_down / link_up. */
    public function setEnabled(bool $enabled): void
    {
        $this->enabled = $enabled;
        $this->refresh();
    }

    /** Пересчитывает состояние после включения или выключения канала либо узла на его концах. */
    public function refresh(): void
    {
        $up = $this->enabled && $this->a->node->up && $this->b->node->up;
        if ($up === $this->up) {
            return;
        }
        $this->up = $up;
        $this->generation++;
        $now = $this->sim->now();
        $this->busyUntil = $this->lastArrival = [$now, $now];
        $this->waiting = [new \SplQueue(), new \SplQueue()];
        foreach ([$this->a, $this->b] as $port) {
            $port->node->linkChanged($port, $up);
        }
    }

    /**
     * Событие link_change: новые задержка, джиттер, помехи или скорость.
     *
     * @param array{delay?: float, jitter?: float, noise?: float, bandwidth?: array{0: float, 1: float}} $changes
     */
    public function change(array $changes): void
    {
        $this->delay = $changes['delay'] ?? $this->delay;
        $this->jitter = $changes['jitter'] ?? $this->jitter;
        $this->noise = $changes['noise'] ?? $this->noise;
        $this->bandwidth = $changes['bandwidth'] ?? $this->bandwidth;
    }

    public static function flipBit(string $frame, int $bit): string
    {
        $frame[$bit >> 3] = chr(ord($frame[$bit >> 3]) ^ (1 << ($bit & 7)));

        return $frame;
    }

    /** @return ?int номер инвертированного бита или null, если кадр дошёл целым */
    public function corruption(int $direction, int $length): ?int
    {
        $ber = $this->noise;
        if ($this->burst !== null) {
            $switch = $this->bad[$direction] ? $this->burst['r'] : $this->burst['p'];
            if ($this->sim->rng->nextFloat() < $switch) {
                $this->bad[$direction] = !$this->bad[$direction];
            }
            if ($this->bad[$direction]) {
                $ber = $this->burst['noise'];
            }
        }
        $bits = $length * 8;
        if ($ber > 0 && $this->sim->rng->nextFloat() < -expm1($bits * log1p(-$ber))) {
            return $this->sim->rng->getInt(0, $bits - 1);
        }

        return null;
    }

    /** RED: решение при постановке в очередь по средней длине очереди. */
    private function red(int $direction, int $ahead, float $now): ?string
    {
        $state = &$this->red[$direction];
        if ($ahead === 0 && $this->busyUntil[$direction] <= $now) {
            // очередь простаивала: среднее затухает так, будто всё это время приходили пустые замеры
            $idle = ($now - $this->busyUntil[$direction]) / $this->serializationTime(self::RED_MEAN_FRAME, $direction);
            $state['avg'] *= (1 - self::RED_WEIGHT) ** $idle;
        } else {
            $state['avg'] = (1 - self::RED_WEIGHT) * $state['avg'] + self::RED_WEIGHT * $ahead;
        }
        $minThreshold = max(1, $this->queueLimit / 10);
        $maxThreshold = 3 * $minThreshold;
        if ($state['avg'] < $minThreshold) {
            $state['count'] = -1;

            return null;
        }
        if ($state['avg'] >= $maxThreshold) {
            $state['count'] = 0;

            return 'RED';
        }
        $state['count']++;
        $pb = self::RED_MAX_P * ($state['avg'] - $minThreshold) / ($maxThreshold - $minThreshold);
        $pa = $state['count'] * $pb >= 1 ? 1.0 : $pb / (1 - $state['count'] * $pb);
        if ($this->sim->rng->nextFloat() < $pa) {
            $state['count'] = 0;

            return 'RED';
        }

        return null;
    }

    /** CoDel: решение в момент $time выхода кадра из очереди, $sojourn — сколько он ждал. */
    private function codel(int $direction, float $time, float $sojourn): bool
    {
        $state = &$this->codel[$direction];
        $okToDrop = false;
        if ($sojourn < self::CODEL_TARGET) {
            $state['firstAbove'] = 0.0;
        } elseif ($state['firstAbove'] === 0.0) {
            $state['firstAbove'] = $time + self::CODEL_INTERVAL;
        } elseif ($time >= $state['firstAbove']) {
            $okToDrop = true;
        }
        if ($state['dropping']) {
            if (!$okToDrop) {
                $state['dropping'] = false;
            } elseif ($time >= $state['dropNext']) {
                $state['count']++;
                $state['dropNext'] = self::controlLaw($state['dropNext'], $state['count']);

                return true;
            }

            return false;
        }
        if (!$okToDrop) {
            return false;
        }
        $state['dropping'] = true;
        $delta = $state['count'] - $state['lastCount'];
        $state['count'] = $delta > 1 && $time - $state['dropNext'] < 16 * self::CODEL_INTERVAL ? $delta : 1;
        $state['lastCount'] = $state['count'];
        $state['dropNext'] = self::controlLaw($time, $state['count']);

        return true;
    }

    private static function controlLaw(float $time, int $count): float
    {
        return $time + self::CODEL_INTERVAL / sqrt($count);
    }
}
