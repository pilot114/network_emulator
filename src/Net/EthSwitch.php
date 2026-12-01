<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Bpdu;
use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Igmp;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Pim;
use Oleg\NetworkEmulator\Simulation;

/**
 * Обучающийся коммутатор L2: запоминает MAC отправителей, неизвестные адреса и broadcast рассылает во все порты.
 * Групповые кадры без IGMP snooping тоже уходят во все порты; со snooping — только в порты, где есть
 * участники группы (по отчётам IGMP), и в порты маршрутизаторов (откуда приходят запросы IGMP и PIM).
 */
final class EthSwitch extends Node
{
    /** @var array<string, Port> MAC (бинарный) → порт */
    private array $macTable = [];
    /** @var array<string, array<int, Port>> группа → порты с участниками */
    private array $members = [];
    /** @var array<int, Port> порты, за которыми маршрутизаторы */
    private array $routerPorts = [];
    /** @var array<int, array{access: int}|array{trunk: list<int>}> режимы портов VLAN; по умолчанию — доступ к VLAN 1 */
    private array $vlans = [];
    /** RSTP; без него петля из коммутаторов вызывает широковещательный шторм. */
    public ?Rstp $stp = null;
    /** DHCP snooping и проверка ARP: ответы DHCP и ARP с недоверенных портов. */
    public ?DhcpSnooping $snooping = null;
    private int $epoch = 0;

    public function __construct(string $name, Simulation $sim, public readonly bool $igmpSnooping = false)
    {
        parent::__construct($name, 'switch', $sim);
    }

    public function receive(Port $port, string $frame): void
    {
        if ($this->stp !== null && str_starts_with($frame, Bpdu::GROUP)) {
            $ethernet = Ethernet::decode($frame);
            if (Bpdu::isBpdu($ethernet)) {
                $this->stp->receive($port, Bpdu::decode($ethernet->payload));
            }

            return;
        }
        $state = $this->stp?->state($port) ?? 'forwarding';
        if ($state === 'discarding') {
            return;
        }
        // VLAN кадра: тег на транке или VLAN порта доступа; внутри коммутатора кадр без тега
        $mode = $this->vlans[spl_object_id($port)] ?? ['access' => 1];
        $tag = Ethernet::vlanOf($frame);
        if (isset($mode['trunk'])) {
            if ($tag === null || !in_array($tag, $mode['trunk'], true)) {
                return; // на транке — только разрешённые VLAN с тегом
            }
            $vlan = $tag;
            $frame = Ethernet::untag($frame);
        } elseif ($tag !== null) {
            return; // тег на порту доступа — чужой кадр
        } else {
            $vlan = $mode['access'];
        }
        if ($this->snooping !== null && !$this->snooping->admit($port, $frame)) {
            return; // отброшенный кадр не учит и таблицу MAC
        }
        $this->macTable["$vlan|" . substr($frame, 6, 6)] = $port;
        if ($state === 'learning') {
            return; // порт учит адреса, но ещё не пересылает
        }
        $out = $this->macTable["$vlan|" . substr($frame, 0, 6)] ?? null;
        if ($out === $port) {
            return; // получатель в том же сегменте
        }
        $targets = $out === null ? $this->ports : [$out];
        if ($this->igmpSnooping && substr($frame, 0, 3) === "\x01\x00\x5e" && unpack('n', $frame, 12)[1] === Ethernet::IPV4) {
            $targets = $this->snoop($port, $vlan, Ipv4::decode(substr($frame, 14))) ?? $targets;
        }
        foreach ($targets as $target) {
            if ($target === $port || ($this->stp !== null && $this->stp->state($target) !== 'forwarding')) {
                continue;
            }
            $egress = $this->vlans[spl_object_id($target)] ?? ['access' => 1];
            if (isset($egress['trunk']) ? in_array($vlan, $egress['trunk'], true) : $egress['access'] === $vlan) {
                $target->send(isset($egress['trunk']) ? Ethernet::tag($frame, $vlan) : $frame);
            }
        }
    }

    public function features(): array
    {
        return $this->snooping === null ? [] : [$this->snooping->describe()];
    }

    /**
     * Режим порта: доступ к одному VLAN (кадры без тега) или транк (кадры разрешённых VLAN с тегом 802.1Q).
     *
     * @param array{access: int}|array{trunk: list<int>} $mode
     */
    public function setVlan(Port $port, array $mode): void
    {
        $this->vlans[spl_object_id($port)] = $mode;
    }

    public function linkChanged(Port $port, bool $up): void
    {
        $this->stp?->linkChanged($port, $up);
        // адреса за пропавшим портом забываются, чтобы кадры к ним снова рассылались во все порты
        $this->macTable = array_filter($this->macTable, static fn(Port $p) => $p !== $port);
        unset($this->routerPorts[spl_object_id($port)]);
        foreach ($this->members as &$ports) {
            unset($ports[spl_object_id($port)]);
        }
        unset($ports);
    }

    protected function reset(): void
    {
        $this->epoch++;
        $this->macTable = $this->members = $this->routerPorts = [];
        $this->snooping?->reset();
    }

    protected function boot(): void
    {
        $this->stp?->start();
    }

    /** Поколение загрузки: таймеры, заведённые до перезагрузки, не срабатывают. */
    public function epoch(): int
    {
        return $this->epoch;
    }

    /** Изменение топологии: адреса забываются (кроме выученных на порту $except). */
    public function flush(?Port $except): void
    {
        $this->macTable = array_filter($this->macTable, static fn(Port $p) => $p === $except);
    }

    /** @return ?list<Port> куда слать групповой кадр; null — во все порты своего VLAN */
    private function snoop(Port $port, int $vlan, Ipv4 $packet): ?array
    {
        $id = spl_object_id($port);
        if ($packet->protocol === Igmp::PROTOCOL) {
            $igmp = Igmp::decode($packet->payload);
            if ($igmp->type === Igmp::REPORT) {
                $this->members["$vlan|{$igmp->group}"][$id] = $port;
            } elseif ($igmp->type === Igmp::LEAVE) {
                unset($this->members["$vlan|{$igmp->group}"][$id]); // быстрый выход: за портом коммутатора обычно один хост
            } elseif ($igmp->type === Igmp::QUERY) {
                $this->routerPorts[$id] = $port;
            }

            return null;
        }
        if ($packet->protocol === Pim::PROTOCOL) {
            $this->routerPorts[$id] = $port;
        }
        if ((ip2long($packet->dst) & 0xFFFFFF00) === ip2long('224.0.0.0')) {
            return null; // служебные группы 224.0.0.x — всем
        }

        return array_values(($this->members["$vlan|{$packet->dst}"] ?? []) + $this->routerPorts);
    }
}
