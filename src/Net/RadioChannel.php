<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Wifi;
use Oleg\NetworkEmulator\Simulation;

/**
 * Общий радиоканал точки доступа (802.11 DCF): все беспроводные каналы с общим концом a делят эфир.
 *
 * У каждого радио (точки доступа и каждой станции) одна очередь. Доступ к эфиру — CSMA/CA:
 * если эфир свободен дольше DIFS, кадр уходит сразу, иначе станция отсчитывает случайную
 * задержку в слотах из окна конкуренции [0, CW]; пока эфир занят, отсчёт замирает.
 * Станции, чей отсчёт закончился в одном слоте, передают одновременно — столкновение.
 * Получатель подтверждает целый кадр ACK через SIFS; без ACK отправитель повторяет кадр
 * с удвоенным окном (до RETRY_LIMIT раз). Широковещательные кадры не подтверждаются и не повторяются,
 * точка доступа передаёт их один раз для всех станций. Скрытых станций нет: все слышат всех.
 */
final class RadioChannel
{
    private const SLOT = 9e-6;
    private const SIFS = 10e-6;
    private const DIFS = self::SIFS + 2 * self::SLOT;
    /** Преамбула и заголовок PLCP 802.11a/g. */
    private const PREAMBLE = 20e-6;
    private const FCS = 4;
    private const ACK_RATE = 24_000_000;
    private const ACK_LENGTH = 14;
    private const CW_MIN = 15;
    private const CW_MAX = 1023;
    private const RETRY_LIMIT = 7;
    private const EPSILON = 1e-12;

    /**
     * @var array<int, array{queue: list<array<string, mixed>>, remaining: ?int, countFrom: float, cw: int, sequence: int}>
     *      радио по spl_object_id(узел); remaining — оставшиеся слоты отсчёта, отсчёт идёт с countFrom
     */
    private array $radios = [];
    /** Эфир освободится в этот момент (после передачи и ACK). */
    private float $idleAt = 0.0;
    private bool $busy = false;
    /** Поколение запланированной передачи: при изменении состава претендентов план пересчитывается. */
    private int $generation = 0;
    private ?string $bssid = null;

    public function __construct(private readonly Simulation $sim)
    {
    }

    public function attach(Link $link): void
    {
        $this->bssid ??= $link->a->mac;
        $link->channel = $this;
    }

    public function enqueue(Link $link, Port $from, string $frame): void
    {
        $now = $this->sim->now();
        $radio = &$this->radio($from->node);
        // групповые кадры точки доступа не подтверждаются; станция же шлёт любой кадр точке доступа адресно
        $group = $from === $link->a && (ord($frame[0]) & 1) === 1;
        $last = array_key_last($radio['queue']);
        if ($group && $last !== null) {
            // коммутатор рассылает broadcast по всем портам сразу — в эфир он уходит один раз
            $item = &$radio['queue'][$last];
            if (!$item['started'] && $item['group'] && $item['frame'] === $frame && $item['enqueued'] === $now) {
                $item['links'][] = $link;

                return;
            }
            unset($item);
        }
        if (count($radio['queue']) >= $link->queueLimit) {
            $this->sim->frame(new Transmission($link, $from, $this->wire($link, $from, $frame, 0, false), ahead: count($radio['queue']), dropped: 'переполнение (drop-tail)'));

            return;
        }
        $radio['queue'][] = [
            'links' => [$link],
            'fromAp' => $from === $link->a,
            'frame' => $frame,
            'group' => $group,
            'enqueued' => $now,
            'ahead' => count($radio['queue']),
            'retries' => 0,
            'sequence' => $radio['sequence']++ & 0xFFF,
            'started' => false,
        ];
        if (count($radio['queue']) > 1) {
            return; // отсчёт уже идёт для кадра в голове очереди
        }
        if (!$this->busy && $now >= $this->idleAt + self::DIFS) {
            $radio['remaining'] = 0; // эфир свободен дольше DIFS: передача сразу
            $radio['countFrom'] = $now;
        } else {
            $radio['remaining'] = $this->sim->rng->getInt(0, $radio['cw']);
            $radio['countFrom'] = max($now, $this->idleAt + self::DIFS);
        }
        if (!$this->busy) {
            $this->schedule();
        }
    }

    /** @return array<string, mixed> */
    private function &radio(Node $node): array
    {
        $id = spl_object_id($node);
        $this->radios[$id] ??= ['queue' => [], 'remaining' => null, 'countFrom' => 0.0, 'cw' => self::CW_MIN, 'sequence' => 0];

        return $this->radios[$id];
    }

    /** Планирует ближайшую передачу: у кого раньше закончится отсчёт. */
    private function schedule(): void
    {
        $next = null;
        foreach ($this->radios as $radio) {
            if ($radio['remaining'] !== null) {
                $ready = $radio['countFrom'] + $radio['remaining'] * self::SLOT;
                $next = $next === null ? $ready : min($next, $ready);
            }
        }
        if ($next === null) {
            return;
        }
        $generation = ++$this->generation;
        $this->sim->at($next, function () use ($generation): void {
            if ($generation === $this->generation) {
                $this->transmit();
            }
        });
    }

    private function transmit(): void
    {
        $now = $this->sim->now();
        $winners = [];
        foreach ($this->radios as $id => &$radio) {
            if ($radio['remaining'] === null) {
                continue;
            }
            $ready = $radio['countFrom'] + $radio['remaining'] * self::SLOT;
            if ($ready <= $now + self::EPSILON) {
                $winners[] = $id;
            } else {
                // эфир занят: отсчёт замирает на оставшихся слотах
                $radio['remaining'] -= max(0, (int) floor(($now - $radio['countFrom']) / self::SLOT + self::EPSILON));
            }
        }
        unset($radio);

        $this->busy = true;
        $ackTime = self::PREAMBLE + self::ACK_LENGTH * 8 / self::ACK_RATE;
        $collision = count($winners) > 1;
        $unicast = false;
        $end = $now;
        $outcomes = [];
        foreach ($winners as $id) {
            $item = &$this->radios[$id]['queue'][0];
            $item['started'] = true;
            $unicast = $unicast || !$item['group'];
            $item['links'] = array_values(array_filter($item['links'], static fn(Link $link) => $link->isUp()));
            $airtime = 0.0;
            $delivered = false;
            foreach ($item['links'] as $link) {
                $from = $item['fromAp'] ? $link->a : $link->b;
                $wire = $this->wire($link, $from, $item['frame'], $item['sequence'], $item['retries'] > 0);
                $airtime = self::PREAMBLE + (strlen($wire) + self::FCS) * 8 / $link->bandwidth[$item['fromAp'] ? 0 : 1];
                $flipped = $collision ? null : $link->corruption($item['fromAp'] ? 0 : 1, strlen($wire));
                $lost = $collision || $flipped !== null;
                $record = new Transmission(
                    $link,
                    $from,
                    $flipped === null ? $wire : Link::flipBit($wire, $flipped),
                    $airtime + $link->delay,
                    $now - $item['enqueued'],
                    $item['ahead'],
                    $flipped,
                    collision: $collision,
                );
                $this->deliver($record, $now + $airtime + $link->delay, $lost ? null : $item['frame']);
                if (!$lost && !$item['group']) {
                    $delivered = true;
                    $ackAt = $now + $airtime + self::SIFS + $ackTime + $link->delay;
                    $receiver = $link->other($from);
                    $this->deliver(new Transmission($link, $receiver, Wifi::ack($from->mac), $ackTime + $link->delay), $ackAt, null);
                }
            }
            $outcomes[$id] = $item['group'] || $item['links'] === [] || $delivered;
            $end = max($end, $now + $airtime);
            unset($item);
        }
        // за кадром без групповой рассылки следует ACK; при потере отправитель ждёт его столько же
        $this->idleAt = $end + ($unicast ? self::SIFS + $ackTime : 0.0);
        foreach ($this->radios as &$radio) {
            if ($radio['remaining'] !== null) {
                $radio['countFrom'] = $this->idleAt + self::DIFS;
            }
        }
        unset($radio);
        $this->sim->at($this->idleAt, fn() => $this->finish($outcomes));
    }

    /** @param array<int, bool> $outcomes радио → кадр доставлен (или повторять не нужно) */
    private function finish(array $outcomes): void
    {
        $this->busy = false;
        foreach ($outcomes as $id => $success) {
            $radio = &$this->radios[$id];
            $item = &$radio['queue'][0];
            if (!$success && ++$item['retries'] <= self::RETRY_LIMIT) {
                $item['started'] = false;
                $radio['cw'] = min(2 * $radio['cw'] + 1, self::CW_MAX);
            } else {
                array_shift($radio['queue']);
                $radio['cw'] = self::CW_MIN;
            }
            unset($item);
            // новый отсчёт и после успешной передачи (post-backoff), если в очереди ещё есть кадры
            $radio['remaining'] = $radio['queue'] === [] ? null : $this->sim->rng->getInt(0, $radio['cw']);
            $radio['countFrom'] = $this->idleAt + self::DIFS;
            unset($radio);
        }
        $this->schedule();
    }

    /** Кадр в дамп в момент приёма; целый кадр данных — получателю. */
    private function deliver(Transmission $record, float $at, ?string $ethernet): void
    {
        $this->sim->at($at, function () use ($record, $ethernet): void {
            if (!$record->link->isUp()) {
                return;
            }
            $this->sim->frame($record);
            if ($ethernet !== null) {
                $to = $record->to();
                $to->node->receive($to, $ethernet);
            }
        });
    }

    private function wire(Link $link, Port $from, string $frame, int $sequence, bool $retry): string
    {
        return Wifi::data(Ethernet::decode($frame), $this->bssid, $from === $link->a, $sequence, $retry);
    }
}
