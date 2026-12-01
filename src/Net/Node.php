<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Simulation;

abstract class Node
{
    /** @var list<Port> */
    public array $ports = [];
    /** Узел включён (события node_down / node_up). */
    public bool $up = true;
    /** @var list<\Closure(): void> приложения, запускаемые при загрузке узла */
    private array $bootHooks = [];
    /** @var list<\Closure(): void> приложения, теряющие состояние при выключении */
    private array $resetHooks = [];

    /** @param string $type host, router или switch */
    public function __construct(
        public readonly string $name,
        public readonly string $type,
        public readonly Simulation $sim,
    ) {
    }

    public function addPort(string $mac, ?string $ip = null, ?int $prefix = null): Port
    {
        $physical = count(array_filter($this->ports, static fn(Port $p) => $p->parent === null));

        return $this->ports[] = new Port($this, 'eth' . $physical, $mac, $ip, $prefix);
    }

    /** @return list<string> протоколы и защитные функции узла — для show и веб-интерфейса */
    public function features(): array
    {
        return [];
    }

    /** Кадр пришёл из канала на порт узла. */
    abstract public function receive(Port $port, string $frame): void;

    /** Канал порта поднялся или пропал (несущая). */
    public function linkChanged(Port $port, bool $up): void
    {
    }

    /** Выключение теряет всё состояние в памяти; при включении узел загружается заново. */
    public function setUp(bool $up): void
    {
        if ($up === $this->up) {
            return;
        }
        $this->up = $up;
        $this->reset();
        foreach ($this->resetHooks as $hook) {
            $hook();
        }
        foreach ($this->ports as $port) {
            $port->link->refresh();
        }
        $this->sim->log($this->name, $up ? 'узел включён' : 'узел выключен');
        if ($up) {
            $this->start();
        }
    }

    /** Загрузка: в начале моделирования и после включения узла. */
    public function start(): void
    {
        $this->boot();
        foreach ($this->bootHooks as $hook) {
            $hook();
        }
    }

    public function onBoot(\Closure $hook): void
    {
        $this->bootHooks[] = $hook;
    }

    public function onReset(\Closure $hook): void
    {
        $this->resetHooks[] = $hook;
    }

    /** Сброс состояния в памяти (таблицы, соединения) при выключении и включении. */
    protected function reset(): void
    {
    }

    /** Запуск протоколов после включения. */
    protected function boot(): void
    {
    }

    /** Сообщение приложения или протокола; выключенный узел молчит. */
    public function log(string $message): void
    {
        if ($this->up) {
            $this->sim->log($this->name, $message);
        }
    }
}
