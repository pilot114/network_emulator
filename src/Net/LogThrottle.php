<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

/**
 * Журнал частых событий (отброшенные пакеты и кадры): по каждому ключу не чаще раза в секунду,
 * с числом пропущенных сообщений — как ограничение частоты в журналах настоящих устройств.
 */
final class LogThrottle
{
    /** @var array<string, array{until: float, count: int}> ключ → подавление журнала */
    private array $state = [];

    public function __construct(private readonly Node $node)
    {
    }

    /** @param \Closure(): string $message строка журнала; строится, только если попадёт в журнал */
    public function log(string $key, \Closure $message): void
    {
        $now = $this->node->sim->now();
        $state = &$this->state[$key];
        $state ??= ['until' => -INF, 'count' => 0];
        if ($now < $state['until']) {
            $state['count']++;

            return;
        }
        $more = $state['count'] > 0 ? " (и ещё {$state['count']} за секунду до этого)" : '';
        $state = ['until' => $now + 1.0, 'count' => 0];
        $this->node->log($message() . $more);
    }
}
