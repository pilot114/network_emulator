<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Bpdu;

/**
 * RSTP (IEEE 802.1w, 802.1D-2004) на коммутаторе: из сети с резервными связями строится дерево
 * без петель. Коммутатор с наименьшим идентификатором (приоритет, MAC) — корень; у остальных
 * порт с кратчайшим путём к корню — корневой (Root), на каждом сегменте один назначенный
 * порт (Designated) пересылает кадры, лишние — запасные (Alternate) и блокируются.
 *
 * Быстрый переход: назначенный порт предлагает (proposal), соседний мост синхронизируется —
 * блокирует свои назначенные порты — и соглашается (agreement), после чего порт сразу пересылает.
 * Порты к хостам и маршрутизаторам — граничные (edge, как portfast) и пересылают сразу.
 * Пропажа корневого порта — запасной становится корневым без ожидания; тихий отказ соседа
 * замечается через 3 hello (6 с) без BPDU. Изменение топологии (TC) очищает таблицы MAC.
 *
 * @phpstan-type Vector array{0: string, 1: int, 2: string, 3: int}
 */
final class Rstp
{
    private const HELLO = 2.0;
    private const INFO_AGE = 3 * self::HELLO;
    private const FORWARD_DELAY = 15.0;
    private const TC_WHILE = 2 * self::HELLO;

    public readonly string $bridgeId;
    /**
     * @var array<int, array{port: Port, number: int, edge: bool, cost: int, role: string, state: string, received: ?array, heard: float, proposing: bool, epoch: int}>
     */
    private array $ports = [];
    /** @var Vector */
    private array $root;
    private ?int $rootPort = null;
    private float $tcUntil = -1.0;

    public function __construct(private readonly EthSwitch $switch, int $priority)
    {
        $this->bridgeId = pack('n', $priority) . min(array_map(static fn(Port $p) => $p->mac, $switch->ports));
        foreach ($switch->ports as $n => $port) {
            $this->ports[spl_object_id($port)] = [
                'port' => $port, 'number' => $n + 1, 'edge' => $port->link->other($port)->node->type !== 'switch',
                'cost' => (int) round(20_000_000_000_000 / $port->link->bandwidth[$port === $port->link->a ? 0 : 1]),
                'role' => 'designated', 'state' => 'discarding', 'received' => null, 'heard' => 0.0, 'proposing' => false, 'epoch' => 0,
            ];
        }
        $this->root = [$this->bridgeId, 0, $this->bridgeId, 0];
    }

    public function describe(): string
    {
        return 'RSTP: мост ' . Bpdu::bridgeName($this->bridgeId);
    }

    public function start(): void
    {
        foreach ($this->ports as $id => $info) {
            $this->ports[$id] = ['received' => null, 'proposing' => false, 'state' => $info['edge'] ? 'forwarding' : 'discarding'] + $info;
        }
        $this->recompute();
        $this->helloLoop($this->switch->epoch());
    }

    /** Состояние порта для пересылки кадров данных. */
    public function state(Port $port): string
    {
        return $port->link->isUp() ? $this->ports[spl_object_id($port)]['state'] : 'discarding';
    }

    public function linkChanged(Port $port, bool $up): void
    {
        $id = spl_object_id($port);
        $this->ports[$id]['received'] = null;
        $this->ports[$id]['proposing'] = false;
        $this->ports[$id]['state'] = $up && $this->ports[$id]['edge'] ? 'forwarding' : 'discarding';
        $this->recompute();
    }

    public function receive(Port $port, Bpdu $bpdu): void
    {
        $id = spl_object_id($port);
        $info = &$this->ports[$id];
        if ($info['edge']) {
            $info['edge'] = false; // за портом оказался мост: он больше не граничный
            $info['state'] = 'discarding';
            $this->log("порт {$port->name} получил BPDU и перестал быть граничным");
        }
        if ($bpdu->topologyChange) {
            $this->switch->flush($port);
        }
        if ($bpdu->role === Bpdu::ROLE_DESIGNATED) {
            $info['received'] = [$bpdu->root, $bpdu->cost, $bpdu->bridge, $bpdu->portId];
            $info['heard'] = $this->now();
            unset($info);
            $this->recompute();
            $info = &$this->ports[$id];
            if ($bpdu->proposal && $info['role'] === 'root') {
                // синхронизация: свои назначенные порты блокируются, пока не договорятся ниже по дереву
                foreach ($this->ports as $other => $o) {
                    if ($other !== $id && !$o['edge'] && $o['role'] === 'designated' && $o['state'] === 'forwarding') {
                        $this->ports[$other]['state'] = 'discarding';
                        $this->ports[$other]['proposing'] = false;
                    }
                }
                $this->setState($id, 'forwarding');
                $this->send($id, agreement: true);
                foreach (array_keys($this->ports) as $other) {
                    if ($other !== $id) {
                        $this->propose($other);
                    }
                }
            }
            if ($bpdu->proposal && in_array($info['role'], ['alternate', 'backup'], true)) {
                $this->send($id, agreement: true); // заблокированный порт петли не создаст — соглашаемся сразу
            }
        } elseif ($bpdu->agreement && $info['role'] === 'designated' && $info['proposing']) {
            unset($info);
            $this->setState($id, 'forwarding');
        }
    }

    private function recompute(): void
    {
        $now = $this->now();
        $best = [$this->bridgeId, 0, $this->bridgeId, 0];
        $rootPort = null;
        foreach ($this->ports as $id => $info) {
            $r = $info['received'];
            if ($r === null || !$info['port']->link->isUp() || $now - $info['heard'] > self::INFO_AGE || $r[2] === $this->bridgeId) {
                continue;
            }
            $candidate = [$r[0], $r[1] + $info['cost'], $r[2], $r[3]];
            if (self::better($candidate, $best) || ($candidate === $best && $rootPort !== null && $info['number'] < $this->ports[$rootPort]['number'])) {
                [$best, $rootPort] = [$candidate, $id];
            }
        }
        $changedRoot = $best[0] !== $this->root[0] || $rootPort !== $this->rootPort;
        $this->root = $best;
        $this->rootPort = $rootPort;
        if ($changedRoot) {
            $this->log($rootPort === null
                ? 'RSTP: я корень'
                : sprintf('RSTP: корень %s, стоимость %d, корневой порт %s', Bpdu::bridgeName($best[0]), $best[1], $this->ports[$rootPort]['port']->name));
        }
        foreach ($this->ports as $id => $info) {
            $role = match (true) {
                !$info['port']->link->isUp() => 'disabled',
                $info['edge'] => 'designated',
                $id === $rootPort => 'root',
                default => $this->nonRootRole($info, $now),
            };
            if ($role === $info['role']) {
                continue;
            }
            $this->ports[$id]['role'] = $role;
            $this->ports[$id]['proposing'] = false;
            if ($info['role'] !== 'designated' || $role !== 'designated') {
                $this->log("RSTP: порт {$info['port']->name} — " . match ($role) {
                    'root' => 'корневой',
                    'designated' => 'назначенный',
                    'alternate' => 'запасной, блокирован',
                    'backup' => 'резервный, блокирован',
                    'disabled' => 'отключён',
                });
            }
            if ($role === 'root') {
                $this->setState($id, 'forwarding'); // запасной порт становится корневым без ожидания
            } elseif ($role !== 'designated') {
                $this->ports[$id]['state'] = 'discarding';
            }
        }
        foreach (array_keys($this->ports) as $id) {
            $this->propose($id);
        }
    }

    /** @param array<string, mixed> $info */
    private function nonRootRole(array $info, float $now): string
    {
        $r = $info['received'];
        if ($r === null || $now - $info['heard'] > self::INFO_AGE) {
            return 'designated';
        }
        $ours = [$this->root[0], $this->root[1], $this->bridgeId, $this->portId($info)];
        if (self::better($ours, $r)) {
            return 'designated';
        }

        return $r[2] === $this->bridgeId ? 'backup' : 'alternate';
    }

    /** Назначенный порт не пересылает — предлагаем соседу и ждём согласия; запасной путь — по таймеру. */
    private function propose(int $id): void
    {
        $info = $this->ports[$id];
        if ($info['role'] !== 'designated' || $info['edge'] || $info['state'] === 'forwarding' || $info['proposing'] || !$info['port']->link->isUp()) {
            return;
        }
        $this->ports[$id]['proposing'] = true;
        $epoch = ++$this->ports[$id]['epoch'];
        $this->send($id, proposal: true);
        // сосед без RSTP не согласится: тогда learning и forwarding по 15 с, как в классическом STP
        $this->switch->sim->after(self::FORWARD_DELAY, function () use ($id, $epoch): void {
            if ($this->ports[$id]['epoch'] === $epoch && $this->ports[$id]['role'] === 'designated' && $this->ports[$id]['state'] === 'discarding') {
                $this->ports[$id]['state'] = 'learning';
                $this->switch->sim->after(self::FORWARD_DELAY, function () use ($id, $epoch): void {
                    if ($this->ports[$id]['epoch'] === $epoch && $this->ports[$id]['state'] === 'learning') {
                        $this->setState($id, 'forwarding');
                    }
                }, background: true);
            }
        }, background: true);
    }

    private function setState(int $id, string $state): void
    {
        $info = $this->ports[$id];
        if ($info['state'] === $state) {
            return;
        }
        $this->ports[$id]['state'] = $state;
        $this->ports[$id]['proposing'] = false;
        if ($state === 'forwarding' && !$info['edge']) {
            $this->log("RSTP: порт {$info['port']->name} пересылает");
            // новый путь в топологии: соседи забудут устаревшие MAC-адреса
            $this->tcUntil = $this->now() + self::TC_WHILE;
            $this->switch->flush(null);
            foreach (array_keys($this->ports) as $other) {
                if ($this->ports[$other]['role'] === 'designated' && !$this->ports[$other]['edge'] && $other !== $id) {
                    $this->send($other);
                }
            }
        }
    }

    private function helloLoop(int $epoch): void
    {
        if ($epoch !== $this->switch->epoch() || !$this->switch->up) {
            return;
        }
        $now = $this->now();
        $expired = false;
        foreach ($this->ports as $id => $info) {
            if ($info['received'] !== null && $now - $info['heard'] > self::INFO_AGE) {
                $this->ports[$id]['received'] = null;
                $expired = true;
            }
        }
        if ($expired) {
            $this->recompute();
        }
        foreach ($this->ports as $id => $info) {
            if ($info['role'] === 'designated' && !$info['edge']) {
                $this->send($id, proposal: $info['proposing']);
            }
        }
        $this->switch->sim->after(self::HELLO, fn() => $this->helloLoop($epoch), background: true);
    }

    private function send(int $id, bool $proposal = false, bool $agreement = false): void
    {
        $info = $this->ports[$id];
        if (!$info['port']->link->isUp()) {
            return;
        }
        $bpdu = new Bpdu(
            $this->root[0],
            $this->root[1],
            $this->bridgeId,
            $this->portId($info),
            $info['role'] === 'root' ? Bpdu::ROLE_ROOT : ($info['role'] === 'designated' ? Bpdu::ROLE_DESIGNATED : Bpdu::ROLE_ALTERNATE),
            $proposal,
            $agreement,
            $info['state'] !== 'discarding',
            $info['state'] === 'forwarding',
            $this->now() < $this->tcUntil,
        );
        $info['port']->send($bpdu->frame($info['port']->mac));
    }

    /** @param array<string, mixed> $info */
    private function portId(array $info): int
    {
        return 0x8000 | $info['number'];
    }

    /**
     * Вектор $x лучше $y: меньше корень, затем стоимость, мост, порт.
     *
     * @param Vector $x
     * @param Vector $y
     */
    private static function better(array $x, array $y): bool
    {
        foreach ([0, 1, 2, 3] as $i) {
            $order = is_string($x[$i]) ? strcmp($x[$i], $y[$i]) : $x[$i] <=> $y[$i];
            if ($order !== 0) {
                return $order < 0;
            }
        }

        return false;
    }

    private function now(): float
    {
        return $this->switch->sim->now();
    }

    private function log(string $message): void
    {
        $this->switch->log($message);
    }
}
