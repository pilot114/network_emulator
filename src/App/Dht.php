<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\BitTorrent;

/**
 * Распределённая хеш-таблица Mainline DHT (BEP 5) для раздач без трекера: сообщения KRPC
 * (bencode поверх UDP 6881). Узел с идентификатором 160 бит хранит пиров тех раздач, чей
 * info_hash ближе всего к нему по XOR. Поиск get_peers идёт итеративно: у известных узлов
 * спрашиваются пиры или узлы ещё ближе к info_hash; найденным ближайшим узлам пир сообщает
 * о себе announce_peer с выданным ими токеном. Первый известный узел (bootstrap) — сидбокс.
 */
final class Dht
{
    public const PORT = 6881;
    private const K = 8;
    private const ALPHA = 3;
    private const TIMEOUT = 2.0;

    public readonly string $id;
    /** @var array<string, array{ip: string, port: int}> идентификатор → адрес */
    private array $table = [];
    /** @var array<string, array<string, string>> info_hash → «ip:port» → компактная запись пира */
    private array $storage = [];
    /** @var array<string, \Closure(array<string, mixed>, string, int): void> ожидающие ответа по номеру транзакции */
    private array $pending = [];
    private int $transaction = 0;

    public function __construct(private readonly IpNode $node)
    {
        $this->id = sha1("dht:{$node->name}", true);
        $node->udpBind(self::PORT, $this->receive(...));
    }

    /** Свой пир в раздаче (сидбокс публикует файл). */
    public function store(string $infoHash, string $ip, int $port): void
    {
        $this->storage[$infoHash]["$ip:$port"] = inet_pton($ip) . pack('n', $port);
    }

    /**
     * Поиск пиров раздачи через DHT, начиная с bootstrap-узла; затем announce_peer найденным узлам.
     *
     * @param \Closure(list<array{0: string, 1: int}> $peers, int $queries): void $done
     */
    public function lookup(string $infoHash, string $bootstrap, int $port, \Closure $done): void
    {
        $candidates = [['ip' => $bootstrap, 'port' => self::PORT, 'id' => null]];
        foreach ($this->table as $id => $address) {
            $candidates[] = $address + ['id' => $id];
        }
        $state = ['queried' => [], 'peers' => [], 'tokens' => [], 'inFlight' => 0, 'queries' => 0, 'candidates' => $candidates, 'done' => false];
        $this->step($infoHash, $port, $state, $done);
    }

    /** @param array<string, mixed> $state */
    private function step(string $infoHash, int $port, array &$state, \Closure $done): void
    {
        // ближайшие к info_hash непрошенные узлы, не больше ALPHA запросов одновременно
        usort($state['candidates'], fn(array $a, array $b) => strcmp($this->distance($a['id'], $infoHash), $this->distance($b['id'], $infoHash)));
        foreach ($state['candidates'] as $candidate) {
            if ($state['inFlight'] >= self::ALPHA || count($state['queried']) >= self::K * 2) {
                break;
            }
            $key = "{$candidate['ip']}:{$candidate['port']}";
            if (isset($state['queried'][$key])) {
                continue;
            }
            $state['queried'][$key] = true;
            $state['inFlight']++;
            $state['queries']++;
            $this->query($candidate['ip'], $candidate['port'], 'get_peers', ['info_hash' => $infoHash], function (?array $reply, string $ip, int $from) use ($infoHash, $port, &$state, $done): void {
                $state['inFlight']--;
                if ($reply !== null) {
                    if (is_string($reply['token'] ?? null)) {
                        $state['tokens']["$ip:$from"] = $reply['token'];
                    }
                    foreach (is_array($reply['values'] ?? null) ? $reply['values'] : [] as $peer) {
                        if (is_string($peer) && strlen($peer) === 6) {
                            $state['peers'][$peer] = [inet_ntop(substr($peer, 0, 4)), unpack('n', $peer, 4)[1]];
                        }
                    }
                    foreach (str_split(is_string($reply['nodes'] ?? null) ? $reply['nodes'] : '', 26) as $node) {
                        if (strlen($node) === 26) {
                            $id = substr($node, 0, 20);
                            $address = ['ip' => inet_ntop(substr($node, 20, 4)), 'port' => unpack('n', $node, 24)[1]];
                            $this->table[$id] = $address;
                            $state['candidates'][] = $address + ['id' => $id];
                        }
                    }
                }
                $this->step($infoHash, $port, $state, $done);
            });
        }
        if ($state['inFlight'] === 0 && !$state['done']) {
            $state['done'] = true;
            foreach ($state['tokens'] as $key => $token) {
                [$ip, $nodePort] = explode(':', (string) $key);
                $this->query($ip, (int) $nodePort, 'announce_peer', ['info_hash' => $infoHash, 'port' => $port, 'token' => $token], static function (): void {
                });
            }
            $done(array_values($state['peers']), $state['queries']);
        }
    }

    /** @param array<string, mixed> $arguments */
    private function query(string $ip, int $port, string $method, array $arguments, \Closure $callback): void
    {
        $tid = pack('n', $this->transaction = ($this->transaction + 1) & 0xFFFF);
        $this->pending[$tid] = $callback;
        $this->node->udpSend(self::PORT, $ip, $port, BitTorrent::bencode(['t' => $tid, 'y' => 'q', 'q' => $method, 'a' => ['id' => $this->id] + $arguments]));
        $this->node->sim->after(self::TIMEOUT, function () use ($tid, $ip, $port): void {
            if (isset($this->pending[$tid])) {
                $callback = $this->pending[$tid];
                unset($this->pending[$tid]);
                $callback(null, $ip, $port);
            }
        });
    }

    private function receive(string $src, int $srcPort, string $payload): void
    {
        try {
            $message = BitTorrent::bdecode($payload);
        } catch (\UnexpectedValueException) {
            return;
        }
        if (!is_array($message) || !is_string($message['t'] ?? null)) {
            return;
        }
        if (($message['y'] ?? '') === 'r') {
            $callback = $this->pending[$message['t']] ?? null;
            unset($this->pending[$message['t']]);
            $reply = is_array($message['r'] ?? null) ? $message['r'] : [];
            if (is_string($reply['id'] ?? null)) {
                $this->table[$reply['id']] = ['ip' => $src, 'port' => $srcPort];
            }
            $callback?->__invoke($reply, $src, $srcPort);

            return;
        }
        $arguments = is_array($message['a'] ?? null) ? $message['a'] : [];
        if (is_string($arguments['id'] ?? null)) {
            $this->table[$arguments['id']] = ['ip' => $src, 'port' => $srcPort];
        }
        $infoHash = is_string($arguments['info_hash'] ?? null) ? $arguments['info_hash'] : '';
        $reply = ['id' => $this->id];
        $token = substr(sha1("token:$src:{$this->node->name}", true), 0, 8);
        match ($message['q'] ?? '') {
            'get_peers' => $reply += isset($this->storage[$infoHash])
                ? ['token' => $token, 'values' => array_values($this->storage[$infoHash])]
                : ['token' => $token, 'nodes' => $this->closestNodes($infoHash)],
            'announce_peer' => ($arguments['token'] ?? '') === $token && is_int($arguments['port'] ?? null)
                ? $this->store($infoHash, $src, $arguments['port']) : null,
            default => null,
        };
        $this->node->udpSend(self::PORT, $src, $srcPort, BitTorrent::bencode(['t' => $message['t'], 'y' => 'r', 'r' => $reply]));
    }

    /** Компактные записи K ближайших к цели известных узлов (id, IPv4, порт). */
    private function closestNodes(string $target): string
    {
        $ids = array_keys($this->table);
        usort($ids, fn(string $a, string $b) => strcmp($this->distance($a, $target), $this->distance($b, $target)));

        return implode('', array_map(fn(string $id) => $id . inet_pton($this->table[$id]['ip']) . pack('n', $this->table[$id]['port']), array_slice($ids, 0, self::K)));
    }

    private function distance(?string $id, string $target): string
    {
        return $id === null ? str_repeat("\0", 20) : ($id ^ $target); // неизвестный id (bootstrap) — первым
    }

    /** Описание сообщения KRPC для ленты кадров. */
    public static function describe(string $payload): ?string
    {
        try {
            $message = BitTorrent::bdecode($payload);
        } catch (\UnexpectedValueException) {
            return null;
        }
        if (!is_array($message)) {
            return null;
        }
        if (($message['y'] ?? '') === 'q') {
            return 'DHT запрос ' . ($message['q'] ?? '?');
        }
        $reply = is_array($message['r'] ?? null) ? $message['r'] : [];
        if (isset($reply['values'])) {
            return 'DHT ответ: пиров ' . count((array) $reply['values']);
        }
        if (isset($reply['nodes'])) {
            return 'DHT ответ: ближе узлов ' . intdiv(strlen((string) $reply['nodes']), 26);
        }

        return 'DHT ответ';
    }
}
