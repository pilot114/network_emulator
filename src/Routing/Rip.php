<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Routing;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Proto\Ip;
use Oleg\NetworkEmulator\Proto\Rip as Message;

/**
 * RIPv2 (RFC 2453): дистанционно-векторный протокол, метрика — число хопов, 16 — недостижимо.
 * Полная таблица рассылается на 224.0.0.9 каждые 30 с (со случайным разбросом), изменения —
 * сразу (triggered update, следующий — не раньше чем через 1–5 с). Маршрут без обновлений 180 с
 * становится недостижимым и ещё 120 с объявляется с метрикой 16, затем удаляется — поэтому тихий
 * отказ соседа (без пропажи несущей) RIP замечает только через три минуты. Расщеплённый горизонт
 * (split horizon): маршрут не объявляется в порт, через который получен.
 */
final class Rip extends RoutingProtocol
{
    private const UPDATE = 30.0;
    private const UPDATE_SPREAD = 5.0;
    private const TIMEOUT = 180.0;
    private const GARBAGE = 120.0;

    /**
     * @var array<string, array{network: int, prefix: int, metric: int, gateway: ?string, port: Port, stamp: int}>
     *      «сеть/префикс» → маршрут; gateway null — подключённая сеть (метрика 0)
     */
    private array $table = [];
    private int $stamp = 0;
    /** После triggered update следующие 1–5 с изменения копятся и уходят одним сообщением. */
    private bool $triggerHold = false;
    private bool $triggerPending = false;

    public function __construct(IpNode $router)
    {
        parent::__construct($router);
        $router->udpBind(Message::PORT, $this->receive(...));
        $router->joinGroup(Message::GROUP);
    }

    public function describe(): string
    {
        return 'RIPv2: обновления каждые 30 с, недостижимо после 180 с тишины';
    }

    public function start(): void
    {
        foreach ($this->router->addressedPorts() as $port) {
            if ($port->link->isUp()) {
                $this->addConnected($port);
                $this->router->udpSendOn($port, Message::PORT, Message::GROUP, Message::PORT, (new Message(Message::REQUEST))->encode());
            }
        }
        $this->periodic();
    }

    public function linkChanged(Port $port, bool $up): void
    {
        if ($up) {
            $this->addConnected($port);
            $this->router->udpSendOn($port, Message::PORT, Message::GROUP, Message::PORT, (new Message(Message::REQUEST))->encode());
        } else {
            // подключённая сеть и всё, что получено через порт, — недостижимы
            foreach ($this->table as $key => $route) {
                if ($route['port'] === $port && $route['metric'] < Message::INFINITY) {
                    $this->poison($key);
                }
            }
        }
        $this->changed();
    }

    protected function clear(): void
    {
        $this->table = [];
        $this->triggerHold = $this->triggerPending = false;
        $this->install();
    }

    private function addConnected(Port $port): void
    {
        $network = Ip::network($port->ip, $port->prefix);
        $this->table["$network/{$port->prefix}"] = [
            'network' => $network, 'prefix' => $port->prefix, 'metric' => 0, 'gateway' => null, 'port' => $port, 'stamp' => ++$this->stamp,
        ];
    }

    private function periodic(): void
    {
        $this->sendUpdates();
        $this->timer(self::UPDATE + $this->router->sim->rng->getFloat(-self::UPDATE_SPREAD, self::UPDATE_SPREAD), $this->periodic(...));
    }

    private function receive(string $src, int $srcPort, string $payload, Port $port): void
    {
        if ($this->router->ownsAddress($src)) {
            return;
        }
        $message = Message::decode($payload);
        if ($message->command === Message::REQUEST) {
            $this->sendTable($port, $src, $srcPort);

            return;
        }
        if ($srcPort !== Message::PORT || !Ip::inSubnet($src, Ip::network($port->ip, $port->prefix), $port->prefix)) {
            return; // ответы принимаются только от соседей по каналу
        }
        $changed = false;
        foreach ($message->entries as $entry) {
            $key = "{$entry['network']}/{$entry['prefix']}";
            $metric = min($entry['metric'], Message::INFINITY);
            $current = $this->table[$key] ?? null;
            if ($current !== null && $current['gateway'] === null && $current['metric'] < Message::INFINITY) {
                continue; // подключённая сеть
            }
            $sameGateway = $current !== null && $current['gateway'] === $src;
            if ($sameGateway) {
                if ($metric !== $current['metric']) {
                    $metric >= Message::INFINITY ? $this->poison($key) : $this->learn($key, $entry, $metric, $src, $port);
                    $changed = true;
                } elseif ($metric < Message::INFINITY) {
                    $this->learn($key, $entry, $metric, $src, $port); // тот же маршрут: обновляем таймер
                }
            } elseif ($metric < Message::INFINITY && ($current === null || $metric < $current['metric'])) {
                $this->learn($key, $entry, $metric, $src, $port);
                $changed = true;
            }
        }
        if ($changed) {
            $this->changed();
        }
    }

    /** @param array{network: int, prefix: int} $entry */
    private function learn(string $key, array $entry, int $metric, string $gateway, Port $port): void
    {
        $stamp = ++$this->stamp;
        $this->table[$key] = ['network' => $entry['network'], 'prefix' => $entry['prefix'], 'metric' => $metric, 'gateway' => $gateway, 'port' => $port, 'stamp' => $stamp];
        $this->timer(self::TIMEOUT, function () use ($key, $stamp): void {
            if (($this->table[$key]['stamp'] ?? null) === $stamp) {
                $this->router->log("RIP: нет обновлений для {$this->name($key)} 180 с — сеть недостижима");
                $this->poison($key);
                $this->changed();
            }
        });
    }

    /** Маршрут недостижим: объявляется с метрикой 16, пока не истечёт garbage-таймер. */
    private function poison(string $key): void
    {
        $stamp = ++$this->stamp;
        $this->table[$key]['metric'] = Message::INFINITY;
        $this->table[$key]['stamp'] = $stamp;
        $this->timer(self::GARBAGE, function () use ($key, $stamp): void {
            if (($this->table[$key]['stamp'] ?? null) === $stamp) {
                unset($this->table[$key]);
            }
        });
    }

    /** Изменение таблицы: triggered update сразу, следующий — не раньше чем через 1–5 с (RFC 2453, 3.10.1). */
    private function changed(): void
    {
        $this->install();
        if ($this->triggerHold) {
            $this->triggerPending = true;

            return;
        }
        $this->triggerHold = true;
        // triggered update — часть сходимости, поэтому таймеры не фоновые
        $this->timer(0.0, $this->sendUpdates(...), background: false);
        $this->timer($this->router->sim->rng->getFloat(1.0, 5.0), function (): void {
            $this->triggerHold = false;
            if ($this->triggerPending) {
                $this->triggerPending = false;
                $this->changed();
            }
        }, background: false);
    }

    private function install(): void
    {
        $routes = [];
        foreach ($this->table as $route) {
            if ($route['gateway'] !== null && $route['metric'] < Message::INFINITY) {
                $routes[] = [
                    'network' => $route['network'],
                    'prefix' => $route['prefix'],
                    'hops' => [['gateway' => $route['gateway'], 'port' => $route['port']]],
                    'metric' => $route['metric'],
                ];
            }
        }
        $this->router->setRoutes('rip', $routes, 'RIP');
    }

    private function sendUpdates(): void
    {
        foreach ($this->router->addressedPorts() as $port) {
            $this->sendTable($port, Message::GROUP, Message::PORT);
        }
    }

    /** Таблица в порт с расщеплённым горизонтом; метрика при отправке +1 (стоимость канала). */
    private function sendTable(Port $port, string $dst, int $dstPort): void
    {
        if (!$port->link->isUp()) {
            return;
        }
        $entries = [];
        foreach ($this->table as $route) {
            if ($route['gateway'] !== null && $route['port'] === $port) {
                continue;
            }
            $entries[] = ['network' => $route['network'], 'prefix' => $route['prefix'], 'metric' => min($route['metric'] + 1, Message::INFINITY)];
        }
        foreach (array_chunk($entries, Message::MAX_ENTRIES) as $chunk) {
            $this->router->udpSendOn($port, Message::PORT, $dst, $dstPort, (new Message(Message::RESPONSE, $chunk))->encode());
        }
    }

    private function name(string $key): string
    {
        [$network, $prefix] = explode('/', $key);

        return long2ip((int) $network) . "/$prefix";
    }
}
