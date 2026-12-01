<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Http3;
use Oleg\NetworkEmulator\Quic\QuicConnection;

/**
 * Клиентское соединение HTTP/3: DNS, QUIC на UDP 443 (TLS 1.3 внутри рукопожатия QUIC, ALPN h3),
 * управляющий поток с SETTINGS и по двунаправленному потоку на запрос. Потеря пакета задерживает
 * только свой поток — нет блокировки начала очереди, как у TCP.
 */
final class Http3Session
{
    public const PORT = 443;

    private ?QuicConnection $quic = null;
    private bool $failed = false;
    /** @var list<array{path: string, close: bool, done: \Closure}> */
    private array $queue = [];
    /** @var array<int, array{path: string, close: bool, done: \Closure, buffer: string, status: string, body: string, sentAt: float}> */
    private array $streams = [];

    /** @param \Closure(string $reason): void $onError */
    public function __construct(
        private readonly IpNode $node,
        private readonly string $host,
        private readonly \Closure $onError,
    ) {
        DnsClient::resolve($node, $host, function (?string $address, ?string $error): void {
            $address === null ? $this->fail($error) : $this->connect($address);
        });
    }

    /** @param \Closure(string $status, string $body, float $elapsed): void $done */
    public function get(string $path, \Closure $done, bool $close = false): void
    {
        $this->queue[] = ['path' => $path, 'close' => $close, 'done' => $done];
        $this->sendQueued();
    }

    private function connect(string $address): void
    {
        $local = $this->node->sourceAddressFor($address);
        if ($local === null) {
            $this->fail("нет маршрута до $address");

            return;
        }
        $port = $this->node->ephemeralPort();
        $this->quic = new QuicConnection($this->node, $local, $port, $address, self::PORT, $this->node->sim->rng->getBytes(8), false, $this->host);
        $this->node->udpBind($port, fn(string $src, int $srcPort, string $datagram) => $this->quic->receive($datagram));
        $this->quic->onConnected = function (): void {
            if ($this->quic->tls->alpn !== 'h3') {
                $this->fail('сервер не согласовал HTTP/3 (ALPN)');

                return;
            }
            $this->quic->send($this->quic->openStream(false), Http3::controlStream());
            $this->sendQueued();
        };
        $this->quic->onStream = $this->receive(...);
        $this->quic->onError = $this->fail(...);
        $this->quic->start();
    }

    private function sendQueued(): void
    {
        while ($this->quic !== null && $this->quic->established && !$this->failed && $this->queue !== []) {
            $request = array_shift($this->queue);
            $stream = $this->quic->openStream(true);
            $this->streams[$stream] = $request + ['buffer' => '', 'status' => '', 'body' => '', 'sentAt' => $this->node->sim->now()];
            $this->quic->send($stream, Http3::headers([[':method', 'GET'], [':scheme', 'https'], [':authority', $this->host], [':path', $request['path']]]), fin: true);
        }
    }

    private function receive(int $id, string $data, bool $fin): void
    {
        if (!isset($this->streams[$id])) {
            return; // управляющий поток сервера
        }
        $stream = &$this->streams[$id];
        $stream['buffer'] .= $data;
        foreach (Http3::split($stream['buffer']) as $frame) {
            if ($frame['type'] === Http3::HEADERS) {
                $stream['status'] = Http3::decodeHeaders($frame['payload'])[':status'] ?? '';
            } elseif ($frame['type'] === Http3::DATA) {
                $stream['body'] .= $frame['payload'];
            }
        }
        if (!$fin) {
            return;
        }
        $done = $stream;
        unset($stream, $this->streams[$id]);
        $status = match ($done['status']) {
            '200' => '200 OK',
            '404' => '404 Not Found',
            default => $done['status'],
        };
        ($done['done'])($status, $done['body'], $this->node->sim->now() - $done['sentAt']);
        if ($done['close'] && $this->streams === [] && $this->queue === []) {
            $this->quic->close();
        }
    }

    private function fail(string $reason): void
    {
        if ($this->failed) {
            return;
        }
        $this->failed = true;
        $this->queue = $this->streams = [];
        ($this->onError)($reason);
    }
}
