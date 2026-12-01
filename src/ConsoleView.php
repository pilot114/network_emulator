<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Link;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Net\Transmission;

/** Консольная визуализация: топология, лента кадров в стиле tcpdump, сообщения приложений, итоги. */
final class ConsoleView
{
    private const COLORS = [
        'ARP' => '33', 'ICMP' => '36', 'DNS' => '35', 'UDP' => '34', 'RTP' => '38;5;208',
        'TCP' => '32', 'HTTP' => '1;32', 'BT' => '38;5;141', 'WLAN' => '38;5;250',
        'RIP' => '38;5;180', 'OSPF' => '38;5;216', 'BGP' => '38;5;210', 'NDP' => '38;5;222', 'ICMPv6' => '38;5;117', 'DHCP' => '38;5;150', 'IGMP' => '38;5;186', 'PIM' => '38;5;174', 'GRE' => '38;5;109', 'ESP' => '38;5;103', 'STP' => '38;5;144', 'TLS' => '38;5;114', 'QUIC' => '38;5;79', 'SIP' => '38;5;218', 'DHT' => '38;5;183', '?' => '37',
    ];

    private readonly bool $color;
    private readonly FrameDescriber $describer;
    /** @var array<string, int> */
    private array $protocols = [];
    /** @var array<int, array{link: Link, frames: int, bytes: int, corrupted: int, dropped: int}> */
    private array $links = [];

    /** @param bool $showFrames false — только сообщения приложений и итоги (для тяжёлого трафика) */
    public function __construct(private readonly bool $showFrames = true)
    {
        $this->color = getenv('NO_COLOR') === false && stream_isatty(STDOUT);
        $this->describer = new FrameDescriber();
    }

    public function frame(float $time, Transmission $t): void
    {
        // Описываем исходный кадр: искажённый бит известен, его можно вернуть на место
        ['protocol' => $protocol, 'text' => $text] = $this->describer->describe($t->original(), $t->link->linktype());
        $this->protocols[$protocol] = ($this->protocols[$protocol] ?? 0) + 1;
        $stats = &$this->links[spl_object_id($t->link)];
        $stats ??= ['link' => $t->link, 'frames' => 0, 'bytes' => 0, 'corrupted' => 0, 'dropped' => 0];
        if ($t->dropped !== null) {
            $stats['dropped']++;
        } else {
            $stats['frames']++;
            $stats['bytes'] += strlen($t->frame);
        }
        if ($t->flippedBit !== null || $t->collision) {
            $stats['corrupted']++;
        }
        if (!$this->showFrames) {
            return;
        }

        $line = $this->paint($text, self::COLORS[$protocol] ?? self::COLORS['?']);
        $line .= match (true) {
            $t->dropped !== null => $this->paint("  ✗ отброшен очередью: {$t->dropped}", '1;31'),
            $t->collision => $this->paint('  ✗ разрушен столкновением', '1;31'),
            $t->flippedBit !== null => $this->paint('  ✗ искажён помехами — отброшен', '1;31'),
            default => '',
        };
        printf("%11.6f  %-20s %s\n", $time, "{$t->from->node->name} → {$t->to()->node->name}", $line);
    }

    public function log(float $time, string $node, string $message): void
    {
        printf("%11.6f  %s\n", $time, $this->paint("▶ $node: $message", '1;97'));
    }

    public function topology(Network $network): void
    {
        if ($network->about !== null) {
            echo $this->paint($network->about['title'], '1'), "\n\n";
            foreach ($network->about['text'] as $paragraph) {
                echo $paragraph, "\n\n";
            }
            if ($network->about['watch'] !== []) {
                echo $this->paint('На что смотреть:', '1'), "\n";
                foreach ($network->about['watch'] as $item) {
                    $at = $item['at'] === null ? '•' : sprintf('%.3f с', $item['at']);
                    echo '  ', mb_str_pad($at, 9, ' ', STR_PAD_LEFT), '  ', $item['text'], "\n";
                    if ($item['filter'] !== null) {
                        echo str_repeat(' ', 13), 'Wireshark: ', $this->paint($item['filter'], '36'), "\n";
                    }
                }
                echo "\n";
            }
        }
        foreach ($network->nodes as $node) {
            $details = '';
            if ($node instanceof IpNode) {
                $details .= $node->dnsServer !== null ? "  DNS: {$node->dnsServer}" : '';
                $details .= $node->services !== [] ? '  сервисы: ' . implode(', ', $node->services) : '';
            }
            echo $this->paint("{$node->name} [{$node->type}]", '1'), $details, "\n";
            foreach ($node->ports as $port) {
                $peer = $port->link->other($port);
                printf("    %-5s %-18s ↔ %-14s %s\n", $port->name, $port->cidr() ?? '', "{$peer->node->name}:{$peer->name}", $port->link->describe());
            }
            if ($node instanceof IpNode) {
                foreach ($node->routes() as $route) {
                    foreach ($route['hops'] ?: [['gateway' => null, 'port' => null]] as $hop) {
                        printf(
                            "    маршрут %-18s %s%s\n",
                            long2ip($route['network']) . "/{$route['prefix']}",
                            self::hop($hop),
                            $route['source'] === 'connected' || $route['source'] === 'static' ? '' : " [{$route['source']}]",
                        );
                    }
                }
            }
            foreach ($node->features() as $feature) {
                echo "    $feature\n";
            }
        }
        echo "\n", $this->paint('Сценарий трафика', '1'), "\n";
        foreach ($network->traffic as $action) {
            printf("  %8.2f с  %s %s %s%s\n", $action['at'], $action['from']->name, $action['type'], $action['to'], match ($action['type']) {
                'ping' => " ×{$action['count']}",
                'http' => $action['path'],
                'video', 'stream', 'multicast', 'iptv', 'call' => ", {$action['duration']} с",
                'torrent' => " {$action['file']}, " . Format::bytes($action['size']),
                default => '',
            });
        }
        if ($network->traffic === []) {
            echo "  (пусто)\n";
        }
        foreach ($network->events as $event) {
            printf("  %8.2f с  %s: %s\n", $event['at'], $event['link']?->name() ?? $event['node']->name, Network::describeEvent($event));
        }
        if ($network->until !== null) {
            printf("  %8.2f с  конец моделирования\n", $network->until);
        }
    }

    public function summary(float $time, ?string $dumpPath): void
    {
        $frames = array_sum(array_column($this->links, 'frames'));
        $bytes = array_sum(array_column($this->links, 'bytes'));
        $corrupted = array_sum(array_column($this->links, 'corrupted'));
        $dropped = array_sum(array_column($this->links, 'dropped'));
        arsort($this->protocols);

        echo "\n", $this->paint('── Итог ──', '1'), "\n";
        printf("Модельное время: %.6f с\n", $time);
        printf("Кадров: %d (%.1f КБ), искажено помехами: %d, отброшено очередями: %d\n", $frames, $bytes / 1024, $corrupted, $dropped);
        if ($this->protocols !== []) {
            echo 'По протоколам: ', implode(' · ', array_map(
                fn(string $protocol, int $count) => $this->paint($protocol, self::COLORS[$protocol] ?? self::COLORS['?']) . " $count",
                array_keys($this->protocols),
                $this->protocols,
            )), "\n";
        }
        echo "Каналы:\n";
        foreach ($this->links as $stats) {
            printf(
                "  %-16s %-6s кадров %6d  %9.1f КБ  искажено %d%s\n",
                $stats['link']->name(),
                $stats['link']->medium,
                $stats['frames'],
                $stats['bytes'] / 1024,
                $stats['corrupted'],
                $stats['dropped'] > 0 ? "  отброшено очередью {$stats['dropped']}" : '',
            );
        }
        if ($dumpPath !== null) {
            echo "Дамп: $dumpPath\n";
            // Один и тот же поток виден на нескольких каналах: без разделения по интерфейсу
            // Wireshark принял бы копии за ретрансмиссии
            echo "Просмотр: wireshark -o protocols.conversation_deinterlacing_key:.MI $dumpPath\n";
        }
    }

    /** @param array{gateway: ?string, port: ?Port} $hop */
    public static function hop(array $hop): string
    {
        return match (true) {
            $hop['port'] === null && $hop['gateway'] === null => 'в никуда (Null0)',
            $hop['gateway'] === null => "напрямую ({$hop['port']->name})",
            $hop['port'] === null => "через {$hop['gateway']} (рекурсивно)",
            default => "через {$hop['gateway']} ({$hop['port']->name})",
        };
    }

    private function paint(string $text, string $code): string
    {
        return $this->color ? "\e[{$code}m$text\e[0m" : $text;
    }
}
