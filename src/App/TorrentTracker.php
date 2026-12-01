<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\BitTorrent;

/** HTTP-трекер BitTorrent на порту 6969: /announce возвращает пиров раздачи в компактном виде (BEP 23). */
final class TorrentTracker
{
    public const PORT = 6969;
    /** Интервал повторного анонса, с: в модели короче обычных 30 минут. */
    public const INTERVAL = 30;

    /** @var array<string, array<string, string>> info_hash → «ip:port» → 6 байт компактной записи */
    private array $swarms = [];

    public static function install(IpNode $node): self
    {
        $tracker = new self();
        HttpServer::listen($node, self::PORT, $tracker->respond(...));

        return $tracker;
    }

    public function addPeer(string $infoHash, string $ip, int $port): void
    {
        $this->swarms[$infoHash]["$ip:$port"] = inet_pton($ip) . pack('n', $port);
    }

    /** @return array{0: string, 1: string, 2: string} */
    private function respond(string $path, string $client): array
    {
        $query = parse_url($path, PHP_URL_QUERY);
        if (parse_url($path, PHP_URL_PATH) !== '/announce' || !is_string($query)) {
            return ['404 Not Found', 'text/plain; charset=utf-8', "not found\n"];
        }
        parse_str($query, $params);
        $infoHash = $params['info_hash'] ?? null;
        $port = filter_var($params['port'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]);
        if (!is_string($infoHash) || strlen($infoHash) !== 20 || $port === false) {
            return ['400 Bad Request', 'text/plain', BitTorrent::bencode(['failure reason' => 'invalid announce'])];
        }
        $peers = $this->swarms[$infoHash] ?? [];
        unset($peers["$client:$port"]);
        $this->addPeer($infoHash, $client, $port);

        return ['200 OK', 'text/plain', BitTorrent::bencode(['interval' => self::INTERVAL, 'peers' => implode('', $peers)])];
    }
}
