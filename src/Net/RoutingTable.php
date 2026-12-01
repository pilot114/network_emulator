<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Ip;

/**
 * Таблица маршрутизации (RIB) узла: маршруты от разных источников — подключённые сети, статические,
 * RIP, OSPF, BGP. Из маршрутов к одной сети действует источник с наименьшей административной дистанцией;
 * выбирается самый длинный префикс, у которого есть работающий следующий хоп.
 *
 * У маршрута может быть несколько равноценных следующих хопов (ECMP): хоп выбирается хешем потока,
 * поэтому пакеты одного разговора идут одним путём. Хоп без порта — рекурсивный (BGP next hop):
 * порт находится поиском маршрута до шлюза. Маршрут без хопов — blackhole (Null0): пакеты отбрасываются.
 *
 * @phpstan-type Hop array{gateway: ?string, port: ?Port}
 * @phpstan-type Route array{network: int, prefix: int, hops: list<Hop>, source: string, metric: int|float}
 */
final class RoutingTable
{
    /** Административная дистанция по источнику, как у Cisco. */
    public const DISTANCE = ['connected' => 0, 'static' => 1, 'ebgp' => 20, 'ospf' => 110, 'rip' => 120, 'ibgp' => 200];

    /** @var array<string, list<Route>> */
    private array $bySource = [];
    /** @var list<Route> от длинных префиксов к коротким, при равных — по дистанции */
    private array $active = [];

    /** @param list<Hop> $hops */
    public function add(string $source, int $network, int $prefix, array $hops, int|float $metric = 0): void
    {
        $this->bySource[$source][] = ['network' => $network, 'prefix' => $prefix, 'hops' => $hops, 'source' => $source, 'metric' => $metric];
        $this->rebuild();
    }

    /**
     * Заменяет все маршруты источника (протокол пересчитал свою таблицу).
     *
     * @param list<Route> $routes
     * @return list<string> изменения для журнала: «+сеть через …», «−сеть»
     */
    public function replace(string $source, array $routes): array
    {
        $before = self::index($this->bySource[$source] ?? []);
        $this->bySource[$source] = array_map(static fn(array $route) => ['source' => $source] + $route, $routes);
        if ($routes === []) {
            unset($this->bySource[$source]);
        }
        $this->rebuild();
        $after = self::index($this->bySource[$source] ?? []);
        $changes = [];
        foreach ($after as $key => $text) {
            if (($before[$key] ?? null) !== $text) {
                $changes[] = "+$text";
            }
        }
        foreach (array_diff_key($before, $after) as $key => $text) {
            $changes[] = "−$key";
        }

        return $changes;
    }

    /** Убирает маршруты через порт (адрес порта снят). */
    public function removePort(Port $port): void
    {
        foreach ($this->bySource as $source => $routes) {
            $this->bySource[$source] = array_values(array_filter(
                $routes,
                static fn(array $route) => !in_array($port, array_column($route['hops'], 'port'), true),
            ));
        }
        $this->rebuild();
    }

    /** @return list<Route> */
    public function all(): array
    {
        return $this->active;
    }

    /**
     * Маршрут до адреса: шлюз (null — получатель в подключённой сети) и порт.
     *
     * @param int $flow хеш потока для выбора среди равноценных хопов
     * @return array{gateway: ?string, port: ?Port, route: Route}|null port null — blackhole
     */
    public function lookup(string $dst, int $flow = 0): ?array
    {
        $match = $this->match($dst, $flow);
        if ($match === null) {
            return null;
        }
        [$route, $usable] = $match;
        if ($usable === []) {
            return ['gateway' => null, 'port' => null, 'route' => $route];
        }

        return $usable[$flow % count($usable)] + ['route' => $route];
    }

    /** Ведёт ли маршрут к адресу через этот порт (любой из равноценных хопов) — проверка uRPF. */
    public function reachableVia(string $dst, Port $port): bool
    {
        foreach ($this->match($dst)[1] ?? [] as $hop) {
            if ($hop['port'] === $port) {
                return true;
            }
        }

        return false;
    }

    /**
     * Самый точный действующий маршрут и его работающие хопы; пустой список хопов — blackhole.
     * Хоп с рекурсивным шлюзом раскрывается в порт по пути к шлюзу (с выбором по хешу потока).
     *
     * @return array{0: array<string, mixed>, 1: list<array{gateway: ?string, port: Port}>}|null
     */
    private function match(string $dst, int $flow = 0, int $depth = 0): ?array
    {
        $address = ip2long($dst);
        foreach ($this->active as $route) {
            if (($address & Ip::mask($route['prefix'])) !== $route['network']) {
                continue;
            }
            if ($route['hops'] === []) {
                return [$route, []];
            }
            $usable = [];
            foreach ($route['hops'] as $hop) {
                if ($hop['port'] !== null) {
                    if ($hop['port']->link->isUp()) {
                        $usable[] = $hop;
                    }
                } elseif ($depth < 2 && ($resolved = $this->match($hop['gateway'], $flow, $depth + 1)) !== null && $resolved[1] !== []) {
                    // рекурсивный next hop: идём к нему тем же путём, что и к самому шлюзу
                    $next = $resolved[1][$flow % count($resolved[1])];
                    $usable[] = ['gateway' => $next['gateway'] ?? $hop['gateway'], 'port' => $next['port']];
                }
            }
            if ($usable !== []) {
                return [$route, $usable];
            }
        }

        return null;
    }

    private function rebuild(): void
    {
        $this->active = array_merge(...array_values($this->bySource));
        usort($this->active, static fn(array $x, array $y): int => [$y['prefix'], self::DISTANCE[$x['source']]] <=> [$x['prefix'], self::DISTANCE[$y['source']]]);
    }

    /**
     * @param list<Route> $routes
     * @return array<string, string> «сеть/префикс» → описание
     */
    private static function index(array $routes): array
    {
        $index = [];
        foreach ($routes as $route) {
            $key = long2ip($route['network']) . "/{$route['prefix']}";
            $hops = array_map(
                static fn(array $hop) => $hop['gateway'] === null ? 'напрямую' : "через {$hop['gateway']}" . ($hop['port'] !== null ? " ({$hop['port']->name})" : ''),
                $route['hops'],
            );
            $index[$key] = "$key " . ($hops === [] ? 'в никуда (Null0)' : implode(' и ', $hops)) . ", метрика {$route['metric']}";
        }

        return $index;
    }
}
