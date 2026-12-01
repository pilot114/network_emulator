<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Ip;
use Oleg\NetworkEmulator\Proto\Ip6;

/**
 * Статическая маршрутизация: заполняет таблицы маршрутизаторов без протоколов маршрутизации
 * кратчайшими путями до всех подсетей (алгоритм Дейкстры, метрика — суммарная задержка каналов),
 * как сошедшийся протокол. Равноценные пути дают несколько следующих хопов (ECMP).
 */
final class Routing
{
    /** Добавка к метрике за каждый хоп: при равных задержках выигрывает путь короче. */
    private const HOP_COST = 1e-6;
    /** Пути, различающиеся меньше чем на это, равноценны (погрешность сложения задержек). */
    private const EPSILON = 1e-12;

    /**
     * @param list<IpNode> $routers все маршрутизаторы — пути проходят и через маршрутизаторы с протоколами
     * @param list<IpNode> $static маршрутизаторы, которым нужны статические маршруты
     * @param list<Port> $private порты в частные сети за NAT: маршрутов к этим сетям ни у кого нет
     * @param list<array{address: string, router: IpNode, port: Port, host: string}> $anycast адрес /32,
     *        который объявляют несколько маршрутизаторов (каждый — через свой хост): маршрут ведёт к ближайшему
     */
    public static function compute(array $routers, array $static, array $private = [], array $anycast = []): void
    {
        /** @var array<string, array{network: int, prefix: int, ports: list<Port>}> $subnets */
        $subnets = [];
        foreach ($routers as $router) {
            foreach ($router->ports as $port) {
                if ($port->link->tunnel !== null || $port->ip === null) {
                    continue; // через туннели — только маршруты из описания или протоколов
                }
                $network = Ip::network($port->ip, $port->prefix);
                $key = "$network/{$port->prefix}";
                $subnets[$key] ??= ['network' => $network, 'prefix' => $port->prefix, 'ports' => []];
                $subnets[$key]['ports'][] = $port;
            }
        }

        // Маршрутизаторы смежны, если у них есть общая подсеть
        $adjacent = [];
        foreach ($subnets as $subnet) {
            foreach ($subnet['ports'] as $port) {
                foreach ($subnet['ports'] as $peer) {
                    if ($peer->node !== $port->node) {
                        $adjacent[$port->node->name][] = [
                            'to' => $peer->node->name,
                            'via' => $port,
                            'gateway' => $peer->ip,
                            'cost' => $port->link->delay + ($peer->link === $port->link ? 0.0 : $peer->link->delay) + self::HOP_COST,
                        ];
                    }
                }
            }
        }

        foreach ($static as $router) {
            [$distance, $firstHops] = self::shortestPaths($router->name, $adjacent);
            foreach ($subnets as $subnet) {
                if (array_intersect_key(array_flip(array_map('spl_object_id', $subnet['ports'])), array_flip(array_map('spl_object_id', $private))) !== []) {
                    continue;
                }
                $best = null;
                $hops = [];
                foreach ($subnet['ports'] as $port) {
                    if ($port->node === $router) {
                        continue 2; // подсеть подключена напрямую
                    }
                    $name = $port->node->name;
                    if (!isset($distance[$name])) {
                        continue;
                    }
                    if ($best === null || $distance[$name] < $best - self::EPSILON) {
                        [$best, $hops] = [$distance[$name], $firstHops[$name]];
                    } elseif ($distance[$name] <= $best + self::EPSILON) {
                        $hops += $firstHops[$name];
                    }
                }
                if ($hops !== []) {
                    $router->addRoute($subnet['network'], $subnet['prefix'], array_map(
                        static fn(array $edge) => ['gateway' => $edge['gateway'], 'port' => $edge['via']],
                        array_values($hops),
                    ));
                }
            }
            foreach (self::groupAnycast($anycast) as $address => $instances) {
                $best = null;
                foreach ($instances as $instance) {
                    $d = $instance['router'] === $router ? 0.0 : ($distance[$instance['router']->name] ?? null);
                    if ($d !== null && ($best === null || $d < $best[0])) {
                        $best = [$d, $instance];
                    }
                }
                if ($best === null) {
                    continue;
                }
                $instance = $best[1];
                $hops = $instance['router'] === $router
                    ? [['gateway' => $instance['host'], 'port' => $instance['port']]]
                    : array_map(static fn(array $edge) => ['gateway' => $edge['gateway'], 'port' => $edge['via']], array_values($firstHops[$instance['router']->name]));
                $router->addRoute(ip2long($address), 32, $hops);
            }
        }
    }

    /**
     * @param list<array{address: string, router: IpNode, port: Port, host: string}> $anycast
     * @return array<string, list<array{address: string, router: IpNode, port: Port, host: string}>>
     */
    private static function groupAnycast(array $anycast): array
    {
        $groups = [];
        foreach ($anycast as $instance) {
            $groups[$instance['address']][] = $instance;
        }

        return $groups;
    }

    /** Статические маршруты IPv6 всех маршрутизаторов по глобальным адресам их портов (без ECMP). */
    public static function compute6(array $routers): void
    {
        $subnets = [];
        foreach ($routers as $router) {
            foreach ($router->ports as $port) {
                foreach ($port->link->tunnel === null ? $port->ip6 : [] as $address) {
                    $network = Ip6::network($address['address'], $address['prefix']);
                    $key = bin2hex($network) . "/{$address['prefix']}";
                    $subnets[$key] ??= ['network' => $network, 'prefix' => $address['prefix'], 'ports' => []];
                    $subnets[$key]['ports'][] = ['port' => $port, 'address' => $address['address']];
                }
            }
        }
        $adjacent = [];
        foreach ($subnets as $subnet) {
            foreach ($subnet['ports'] as ['port' => $port]) {
                foreach ($subnet['ports'] as ['port' => $peer, 'address' => $address]) {
                    if ($peer->node !== $port->node) {
                        $adjacent[$port->node->name][] = [
                            'to' => $peer->node->name,
                            'via' => $port,
                            'gateway' => $address,
                            'cost' => $port->link->delay + ($peer->link === $port->link ? 0.0 : $peer->link->delay) + self::HOP_COST,
                        ];
                    }
                }
            }
        }
        foreach ($routers as $router) {
            if (($adjacent[$router->name] ?? []) === []) {
                continue;
            }
            [$distance, $firstHops] = self::shortestPaths($router->name, $adjacent);
            foreach ($subnets as $subnet) {
                $best = null;
                foreach ($subnet['ports'] as ['port' => $port]) {
                    if ($port->node === $router) {
                        continue 2;
                    }
                    $name = $port->node->name;
                    if (isset($distance[$name]) && ($best === null || $distance[$name] < $distance[$best])) {
                        $best = $name;
                    }
                }
                if ($best !== null) {
                    $hop = array_values($firstHops[$best])[0];
                    $router->v6->addRoute($subnet['network'], $subnet['prefix'], $hop['gateway'], $hop['via']);
                }
            }
        }
    }

    /**
     * @param array<string, list<array{to: string, via: Port, gateway: string, cost: float}>> $adjacent
     * @return array{0: array<string, float>, 1: array<string, array<string, array{to: string, via: Port, gateway: string, cost: float}>>}
     *         расстояния и все первые хопы кратчайших путей (ключ — адрес шлюза)
     */
    private static function shortestPaths(string $source, array $adjacent): array
    {
        $distance = [$source => 0.0];
        $firstHops = [$source => []];
        $done = [];
        while (true) {
            $current = null;
            foreach ($distance as $name => $d) {
                if (!isset($done[$name]) && ($current === null || $d < $distance[$current])) {
                    $current = $name;
                }
            }
            if ($current === null) {
                return [$distance, $firstHops];
            }
            $done[$current] = true;
            foreach ($adjacent[$current] ?? [] as $edge) {
                $candidate = $distance[$current] + $edge['cost'];
                $hops = $current === $source ? [$edge['gateway'] => $edge] : $firstHops[$current];
                $known = $distance[$edge['to']] ?? null;
                if ($known === null || $candidate < $known - self::EPSILON) {
                    $distance[$edge['to']] = $candidate;
                    $firstHops[$edge['to']] = $hops;
                } elseif ($candidate <= $known + self::EPSILON && !isset($done[$edge['to']])) {
                    $firstHops[$edge['to']] += $hops; // равноценный путь
                }
            }
        }
    }
}
