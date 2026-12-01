<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Routing;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Port;

/**
 * Протокол маршрутизации на маршрутизаторе: запускается при старте моделирования и после
 * включения узла, останавливается при выключении (теряя всё состояние), реагирует на каналы.
 */
abstract class RoutingProtocol
{
    /** Поколение: таймеры, заведённые до остановки протокола, не срабатывают. */
    private int $epoch = 0;

    public function __construct(protected readonly IpNode $router)
    {
    }

    abstract public function start(): void;

    /** Строит одноадресные маршруты; иначе (PIM) маршрутизатор получает статические. */
    public function unicast(): bool
    {
        return true;
    }

    abstract public function linkChanged(Port $port, bool $up): void;

    /** Строка для show и веб-интерфейса: протокол и его параметры. */
    abstract public function describe(): string;

    /** Выключение узла: состояние теряется, маршруты протокола исчезают из таблицы. */
    public function stop(): void
    {
        $this->epoch++;
        $this->clear();
    }

    abstract protected function clear(): void;

    /**
     * Таймер протокола; фоновый (периодические hello и обновления) не продлевает моделирование.
     */
    protected function timer(float $delay, \Closure $action, bool $background = true): void
    {
        $epoch = $this->epoch;
        $this->router->sim->after($delay, function () use ($epoch, $action): void {
            if ($epoch === $this->epoch && $this->router->up) {
                $action();
            }
        }, $background);
    }
}
