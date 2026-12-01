<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Oleg\NetworkEmulator\App\HttpClient;
use Oleg\NetworkEmulator\App\IptvClient;
use Oleg\NetworkEmulator\App\MulticastSource;
use Oleg\NetworkEmulator\App\Ping;
use Oleg\NetworkEmulator\App\SipPhone;
use Oleg\NetworkEmulator\App\StreamClient;
use Oleg\NetworkEmulator\App\TorrentClient;
use Oleg\NetworkEmulator\App\Traceroute;
use Oleg\NetworkEmulator\App\VideoPlayer;
use Oleg\NetworkEmulator\Net\Link;
use Oleg\NetworkEmulator\Net\Node;

/** Собранная сеть и сценарий: трафик и события (отказы, изменения каналов). */
final class Network
{
    /**
     * @param array<string, Node> $nodes
     * @param list<Link> $links
     * @param list<array<string, mixed>> $traffic действия: at, from (IpNode), type, to и поля своего типа
     * @param list<array{at: float, type: string, link: ?Link, node: ?Node, changes: array<string, mixed>}> $events
     * @param ?float $until срок моделирования, с; null — пока не завершится весь трафик
     * @param ?array{title: string, text: list<string>, watch: list<array{at: ?float, text: string, filter: ?string}>} $about
     *        объяснение сценария для человека: что происходит и на что смотреть
     */
    public function __construct(
        public readonly array $nodes,
        public readonly array $links,
        public readonly array $traffic,
        public readonly array $events = [],
        public readonly ?float $until = null,
        public readonly ?array $about = null,
    ) {
    }

    /** Запуск сценария: загрузка узлов (протоколы, DHCP) в момент 0, трафик и события — в свои моменты. */
    public function start(Simulation $sim): void
    {
        foreach ($this->nodes as $node) {
            $sim->at(0.0, $node->start(...));
        }
        $this->scheduleTraffic($sim);
        $this->scheduleEvents($sim);
    }

    private function scheduleEvents(Simulation $sim): void
    {
        foreach ($this->events as $event) {
            $sim->at($event['at'], static function () use ($sim, $event): void {
                $link = $event['link'];
                match ($event['type']) {
                    'link_down' => $link->setEnabled(false),
                    'link_up' => $link->setEnabled(true),
                    'link_change' => $link->change($event['changes']),
                    'node_down' => $event['node']->setUp(false),
                    'node_up' => $event['node']->setUp(true),
                };
                if ($link !== null) {
                    $sim->log($link->name(), self::describeEvent($event));
                }
            });
        }
    }

    /** @param array{type: string, link: ?Link, node: ?Node, changes: array<string, mixed>} $event */
    public static function describeEvent(array $event): string
    {
        $changes = $event['changes'];
        $parts = [];
        if (isset($changes['delay'])) {
            $parts[] = 'задержка ' . Format::ms($changes['delay']) . ' мс';
        }
        if (isset($changes['jitter'])) {
            $parts[] = 'джиттер до ' . Format::ms($changes['jitter']) . ' мс';
        }
        if (isset($changes['noise'])) {
            $parts[] = "BER {$changes['noise']}";
        }
        if (isset($changes['bandwidth'])) {
            [$ab, $ba] = $changes['bandwidth'];
            $parts[] = 'скорость ' . ($ab === $ba ? Format::bandwidth($ab) : Format::bandwidth($ab) . ' / ' . Format::bandwidth($ba));
        }

        return match ($event['type']) {
            'link_down' => 'канал отключён',
            'link_up' => 'канал включён',
            'link_change' => 'параметры канала: ' . implode(', ', $parts),
            'node_down' => "узел {$event['node']->name} выключен",
            'node_up' => "узел {$event['node']->name} включён",
        };
    }

    private function scheduleTraffic(Simulation $sim): void
    {
        foreach ($this->traffic as $action) {
            $sim->at($action['at'], static fn() => match ($action['type']) {
                'ping' => Ping::run($action['from'], $action['to'], $action['count'], $action['ipv6'], $action['size']),
                'traceroute' => Traceroute::run($action['from'], $action['to'], $action['ipv6']),
                'http' => HttpClient::get($action['from'], $action['to'], $action['path'], $action['version']),
                'video' => VideoPlayer::run($action['from'], $action['to'], $action['duration'], $action['version']),
                'stream' => StreamClient::run($action['from'], $action['to'], $action['duration']),
                'torrent' => TorrentClient::of($action['from'])->download($action['file'], $action['size'], $action['to'], $action['dht'], $action['corrupt']),
                'multicast' => MulticastSource::run($action['from'], $action['to'], $action['duration']),
                'iptv' => IptvClient::run($action['from'], $action['to'], $action['duration']),
                'call' => SipPhone::of($action['from'])->call($action['to'], $action['duration']),
            });
        }
    }

    /** @return array<string, int> тип узла → количество */
    public function countByType(): array
    {
        return array_count_values(array_map(static fn(Node $node) => $node->type, array_values($this->nodes)));
    }
}
