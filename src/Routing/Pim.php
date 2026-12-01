<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Routing;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Proto\Igmp;
use Oleg\NetworkEmulator\Proto\Ip;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Pim as Message;

/**
 * Групповая маршрутизация PIM в плотном режиме (PIM-DM, RFC 3973) и опрашивающий IGMPv2.
 *
 * Поток источника S в группу G сначала заливается всем соседям PIM (flood) — но только если он
 * пришёл с порта, ведущего к источнику по таблице маршрутизации (проверка RPF). Маршрутизатор,
 * которому поток не нужен (нет ни участников IGMP, ни соседей ниже по дереву), отсекает себя:
 * шлёт Prune вверх, и вышестоящий перестаёт слать в этот порт на 210 с, после чего поток снова
 * заливается. Появился участник — Graft вверх, и поток возвращается сразу, не дожидаясь.
 *
 * IGMP: общий запрос членства каждые 125 с в сети без других маршрутизаторов; участник считается
 * ушедшим через 260 с тишины или через 2 с после Leave, если на групповой запрос никто не ответил.
 */
final class Pim extends RoutingProtocol
{
    private const HELLO = 30.0;
    private const HOLDTIME = 105;
    private const PRUNE_HOLD = 210.0;
    private const QUERY = 125.0;
    private const MEMBERSHIP = 260.0;
    private const LAST_MEMBER = 2.0;

    /** @var array<int, array<string, float>> порт → сосед PIM → до какого времени он жив */
    private array $neighbors = [];
    /** @var array<int, array<string, float>> порт → группа → до какого времени есть участники */
    private array $members = [];
    /**
     * @var array<string, array{source: string, group: string, in: Port, upstream: ?string, pruned: array<int, float>, prunedUpstream: bool}>
     *      «S|G» → состояние дерева источника
     */
    private array $trees = [];

    public function __construct(IpNode $router)
    {
        parent::__construct($router);
        $router->joinGroup(Message::ALL_ROUTERS);
        $router->joinGroup(Igmp::ALL_ROUTERS);
        $router->ipListen(Message::PROTOCOL, $this->receivePim(...));
        $router->ipListen(Igmp::PROTOCOL, $this->receiveIgmp(...));
        $router->multicastForwarder = $this->forward(...);
    }

    public function describe(): string
    {
        return 'PIM-DM и IGMPv2: групповая рассылка заливкой с отсечением (prune) ненужных ветвей';
    }

    public function unicast(): bool
    {
        return false; // проверка RPF опирается на одноадресные маршруты другого источника
    }

    public function start(): void
    {
        $this->helloLoop();
        $this->queryLoop();
    }

    public function linkChanged(Port $port, bool $up): void
    {
        $id = spl_object_id($port);
        unset($this->neighbors[$id], $this->members[$id]);
        foreach ($this->trees as $key => $tree) {
            if ($tree['in'] === $port) {
                unset($this->trees[$key]); // путь к источнику изменится — дерево строится заново
            }
        }
        if ($up) {
            $this->hello($port);
        }
    }

    protected function clear(): void
    {
        $this->neighbors = $this->members = $this->trees = [];
    }

    // --- PIM -------------------------------------------------------------------------

    private function helloLoop(): void
    {
        foreach ($this->router->addressedPorts() as $port) {
            $this->hello($port);
        }
        $this->timer(self::HELLO, $this->helloLoop(...));
    }

    private function hello(Port $port): void
    {
        $this->router->sendIpOn($port, Message::ALL_ROUTERS, Message::PROTOCOL, (new Message(Message::HELLO, holdtime: self::HOLDTIME))->encode());
    }

    private function receivePim(Ipv4 $packet, Port $port): void
    {
        if ($this->router->ownsAddress($packet->src)) {
            return;
        }
        $message = Message::decode($packet->payload);
        $id = spl_object_id($port);
        if ($message->type === Message::HELLO) {
            $known = isset($this->neighbors[$id][$packet->src]);
            $this->neighbors[$id][$packet->src] = $this->now() + $message->holdtime;
            if (!$known) {
                $this->router->log("PIM: сосед {$packet->src} ({$port->name})");
            }

            return;
        }
        if ($message->upstream !== $port->ip) {
            return; // сообщение другому маршрутизатору сегмента
        }
        $key = "{$message->source}|{$message->group}";
        if ($message->type === Message::JOIN_PRUNE && $message->prune && isset($this->trees[$key])) {
            $this->trees[$key]['pruned'][$id] = $this->now() + self::PRUNE_HOLD;
            $this->router->log("PIM: ({$message->source}, {$message->group}) — {$packet->src} отсёк ветвь за {$port->name}");
            $this->checkPrune($key);
        } elseif ($message->type === Message::GRAFT) {
            $this->router->sendIpOn($port, $packet->src, Message::PROTOCOL, (new Message(Message::GRAFT_ACK, $packet->src, $message->group, $message->source))->encode());
            if (isset($this->trees[$key])) {
                unset($this->trees[$key]['pruned'][$id]);
                $this->router->log("PIM: ({$message->source}, {$message->group}) — {$packet->src} вернул ветвь за {$port->name} (graft)");
                $this->graft($key);
            }
        }
    }

    /** Групповой пакет данных: проверка RPF и рассылка по дереву. */
    private function forward(Ipv4 $packet, Port $in): void
    {
        if (!$this->router->up || $packet->ttl <= 1 || (ip2long($packet->dst) & 0xFFFFFF00) === ip2long('224.0.0.0')) {
            return; // 224.0.0.x не маршрутизируется
        }
        $route = $this->router->lookup($packet->src);
        if ($route === null || $route['port'] !== $in) {
            return; // RPF: поток пришёл не с той стороны, где источник
        }
        $key = "{$packet->src}|{$packet->dst}";
        $this->trees[$key] ??= [
            'source' => $packet->src, 'group' => $packet->dst, 'in' => $in, 'upstream' => $route['gateway'], 'pruned' => [], 'prunedUpstream' => false,
        ];
        $out = $this->outgoing($key);
        if ($out === []) {
            $this->checkPrune($key);

            return;
        }
        $packet->ttl--;
        foreach ($out as $port) {
            $this->router->forwardMulticast($port, $packet);
        }
    }

    /** @return list<Port> порты, куда идёт поток: соседи PIM без отсечения и сети с участниками */
    private function outgoing(string $key): array
    {
        $tree = $this->trees[$key];
        $now = $this->now();
        $out = [];
        foreach ($this->router->addressedPorts() as $port) {
            $id = spl_object_id($port);
            if ($port === $tree['in'] || !$port->link->isUp()) {
                continue;
            }
            $members = ($this->members[$id][$tree['group']] ?? 0) > $now;
            $neighbors = array_filter($this->neighbors[$id] ?? [], static fn(float $until) => $until > $now) !== [];
            $pruned = ($tree['pruned'][$id] ?? 0) > $now;
            if ($members || ($neighbors && !$pruned)) {
                $out[] = $port;
            }
        }

        return $out;
    }

    /** Поток никому не нужен — Prune вверх, к соседу на пути к источнику. */
    private function checkPrune(string $key): void
    {
        $tree = &$this->trees[$key];
        if ($tree['prunedUpstream'] || $tree['upstream'] === null || $this->outgoing($key) !== []) {
            return;
        }
        $tree['prunedUpstream'] = true;
        $this->router->log("PIM: ({$tree['source']}, {$tree['group']}) не нужен — Prune к {$tree['upstream']}");
        $this->router->sendIpOn($tree['in'], Message::ALL_ROUTERS, Message::PROTOCOL, (new Message(Message::JOIN_PRUNE, $tree['upstream'], $tree['group'], $tree['source'], prune: true, holdtime: (int) self::PRUNE_HOLD))->encode());
        $this->timer(self::PRUNE_HOLD, function () use ($key): void {
            if (isset($this->trees[$key])) {
                $this->trees[$key]['prunedUpstream'] = false; // отсечение вверху истекло: поток снова заливается
            }
        });
    }

    /** Поток снова нужен — Graft вверх, если мы его отсекли. */
    private function graft(string $key): void
    {
        $tree = &$this->trees[$key];
        if (!$tree['prunedUpstream'] || $tree['upstream'] === null) {
            return;
        }
        $tree['prunedUpstream'] = false;
        $this->router->log("PIM: ({$tree['source']}, {$tree['group']}) снова нужен — Graft к {$tree['upstream']}");
        $this->router->sendIpOn($tree['in'], $tree['upstream'], Message::PROTOCOL, (new Message(Message::GRAFT, $tree['upstream'], $tree['group'], $tree['source']))->encode());
    }

    // --- IGMP ------------------------------------------------------------------------

    private function queryLoop(): void
    {
        foreach ($this->router->addressedPorts() as $port) {
            if ($port->link->other($port)->node->type !== 'router') {
                $this->router->sendIpOn($port, Igmp::ALL_HOSTS, Igmp::PROTOCOL, (new Igmp(Igmp::QUERY, maxResponse: 100))->encode());
            }
        }
        $this->timer(self::QUERY, $this->queryLoop(...));
    }

    private function receiveIgmp(Ipv4 $packet, Port $port): void
    {
        $message = Igmp::decode($packet->payload);
        $id = spl_object_id($port);
        $now = $this->now();
        if ($message->type === Igmp::REPORT) {
            $new = ($this->members[$id][$message->group] ?? 0) <= $now;
            $this->members[$id][$message->group] = $now + self::MEMBERSHIP;
            if ($new) {
                $this->router->log("IGMP: в сети {$port->name} появился участник группы {$message->group}");
                foreach ($this->trees as $key => $tree) {
                    if ($tree['group'] === $message->group) {
                        $this->graft($key);
                    }
                }
            }
        } elseif ($message->type === Igmp::LEAVE && ($this->members[$id][$message->group] ?? 0) > $now) {
            // групповой запрос: остался ли кто-нибудь ещё
            $this->router->sendIpOn($port, $message->group, Igmp::PROTOCOL, (new Igmp(Igmp::QUERY, $message->group, 10))->encode());
            $this->members[$id][$message->group] = min($this->members[$id][$message->group], $now + self::LAST_MEMBER);
            $this->timer(self::LAST_MEMBER, function () use ($id, $message, $port): void {
                if (($this->members[$id][$message->group] ?? 0) <= $this->now()) {
                    unset($this->members[$id][$message->group]);
                    $this->router->log("IGMP: в сети {$port->name} не осталось участников группы {$message->group}");
                    foreach (array_keys($this->trees) as $key) {
                        if ($this->trees[$key]['group'] === $message->group) {
                            $this->checkPrune($key);
                        }
                    }
                }
            }, background: false);
        }
    }

    private function now(): float
    {
        return $this->router->sim->now();
    }
}
