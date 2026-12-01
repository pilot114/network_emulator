<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\TcpConnection;
use Oleg\NetworkEmulator\Proto\BitTorrent;

/**
 * BitTorrent-клиент узла: принимает пиров на порту 6881 и ведёт раздачи.
 * Узел с сервисом torrent — сидбокс: публикует раздачи (у него весь файл) и держит трекер.
 */
final class TorrentClient
{
    public const PORT = 6881;

    /** @var \WeakMap<IpNode, self>|null */
    private static ?\WeakMap $clients = null;
    public readonly string $peerId;
    private ?TorrentTracker $tracker = null;
    private ?Dht $dht = null;
    /** @var array<string, Torrent> info_hash → раздача */
    private array $torrents = [];

    /** Сервис torrent: трекер, узел DHT и раздача опубликованных файлов. */
    public static function install(IpNode $node): void
    {
        $client = self::of($node);
        $client->tracker = TorrentTracker::install($node);
        $client->dht();
    }

    public static function of(IpNode $node): self
    {
        self::$clients ??= new \WeakMap();

        return self::$clients[$node] ??= new self($node);
    }

    private function __construct(public readonly IpNode $node)
    {
        $this->peerId = '-NE0100-' . $node->sim->rng->getBytesFromString('0123456789abcdefghijklmnopqrstuvwxyz', 12);
        $node->tcpListen(self::PORT, fn(TcpConnection $connection) => new TorrentPeer($this, $connection, null));
    }

    public function torrent(string $infoHash): ?Torrent
    {
        return $this->torrents[$infoHash] ?? null;
    }

    private function dht(): Dht
    {
        return $this->dht ??= new Dht($this->node);
    }

    /** Публикует раздачу целого файла: сидбокс сам становится первым пиром на своём трекере и в DHT. */
    public function publish(string $file, int $size): void
    {
        if ($this->tracker === null) {
            throw new \LogicException("у узла {$this->node->name} нет сервиса torrent");
        }
        $torrent = new Torrent($this, $file, $size, complete: true);
        $this->torrents[$torrent->infoHash] ??= $torrent;
        $this->tracker->addPeer($torrent->infoHash, $this->node->ports[0]->ip, self::PORT);
        $this->dht()->store($torrent->infoHash, $this->node->ports[0]->ip, self::PORT);
    }

    /**
     * Скачивание: пиров даёт трекер (повторный анонс каждые 30 с) или DHT без трекера;
     * с каждым новым пиром открывается соединение.
     *
     * @param bool $dht искать пиров через DHT (раздача по magnet-ссылке)
     * @param bool $corrupt сбойный клиент: раздаёт испорченные куски
     */
    public function download(string $file, int $size, string $seedbox, bool $dht = false, bool $corrupt = false): void
    {
        $torrent = new Torrent($this, $file, $size, complete: false, corrupt: $corrupt);
        if (isset($this->torrents[$torrent->infoHash])) {
            $this->node->log("torrent $file: уже в раздаче");

            return;
        }
        $this->torrents[$torrent->infoHash] = $torrent;
        $torrent->log(sprintf('%s, кусков %d%s', Format::bytes($size), $torrent->pieces, $corrupt ? '; клиент сбойный — раздаёт испорченные данные' : ''));
        $dht ? $this->dhtLoop($torrent, $seedbox, first: true) : $this->announce($torrent, $seedbox, first: true);
    }

    private function announce(Torrent $torrent, string $trackerHost, bool $first): void
    {
        $query = http_build_query([
            'info_hash' => $torrent->infoHash,
            'peer_id' => $this->peerId,
            'port' => self::PORT,
            'uploaded' => 0,
            'downloaded' => $torrent->size - $torrent->left(),
            'left' => $torrent->left(),
            'compact' => 1,
        ] + ($first ? ['event' => 'started'] : []), '', '&', PHP_QUERY_RFC3986);
        $session = new HttpSession($this->node, $trackerHost, TorrentTracker::PORT, fn(string $reason) => $torrent->log("трекер недоступен: $reason"));
        $session->get("/announce?$query", function (string $status, string $body) use ($torrent, $trackerHost, $first): void {
            try {
                $response = BitTorrent::bdecode($body);
            } catch (\UnexpectedValueException) {
                $response = null;
            }
            if (!str_starts_with($status, '200') || !is_array($response) || !is_string($response['peers'] ?? null)) {
                $torrent->log("трекер $trackerHost отказал: $status");

                return;
            }
            $peers = array_map(
                static fn(string $peer) => [inet_ntop(substr($peer, 0, 4)), unpack('n', $peer, 4)[1]],
                array_filter(str_split($response['peers'], 6), static fn(string $peer) => strlen($peer) === 6),
            );
            $new = $this->connect($torrent, $peers);
            if ($first || $new > 0) {
                $torrent->log(sprintf('трекер %s вернул пиров: %d, новых соединений: %d', $trackerHost, count($peers), $new));
            }
            // повторный анонс: трекер узнаёт прогресс, клиент — новых пиров
            $interval = is_int($response['interval'] ?? null) ? $response['interval'] : TorrentTracker::INTERVAL;
            $this->node->sim->after($interval, fn() => $this->announce($torrent, $trackerHost, first: false), background: true);
        }, close: true);
    }

    private function dhtLoop(Torrent $torrent, string $bootstrapHost, bool $first): void
    {
        DnsClient::resolve($this->node, $bootstrapHost, function (?string $address, ?string $error) use ($torrent, $bootstrapHost, $first): void {
            if ($address === null) {
                $torrent->log("DHT: $error");

                return;
            }
            $this->dht()->lookup($torrent->infoHash, $address, self::PORT, function (array $peers, int $queries) use ($torrent, $bootstrapHost, $first): void {
                $mine = $this->node->ports[0]->ip;
                $peers = array_values(array_filter($peers, static fn(array $p) => $p[0] !== $mine));
                $new = $this->connect($torrent, $peers);
                if ($first || $new > 0) {
                    $torrent->log(sprintf('DHT: запросов %d, найдено пиров %d, новых соединений %d (без трекера)', $queries, count($peers), $new));
                }
                $this->node->sim->after(TorrentTracker::INTERVAL, fn() => $this->dhtLoop($torrent, $bootstrapHost, first: false), background: true);
            });
        });
    }

    /**
     * @param list<array{0: string, 1: int}> $peers
     * @return int сколько новых соединений открыто
     */
    private function connect(Torrent $torrent, array $peers): int
    {
        $new = 0;
        foreach ($peers as [$ip, $port]) {
            if ($torrent->connectedTo($ip) || $this->node->ownsAddress($ip)) {
                continue;
            }
            $connection = $this->node->tcpOpen($ip, $port);
            if ($connection !== null) {
                new TorrentPeer($this, $connection, $torrent);
                $connection->connect();
                $new++;
            }
        }

        return $new;
    }
}
