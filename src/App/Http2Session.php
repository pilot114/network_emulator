<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Http2;
use Oleg\NetworkEmulator\Tls\TlsConnection;

/**
 * Клиентское соединение HTTPS с HTTP/2: DNS, TCP 443, TLS 1.3 (ALPN h2), затем запросы
 * в отдельных потоках одного соединения — параллельно, без очереди, как в браузере.
 * Окно приёма потока 4 МБ, соединения — 16 МБ; по мере чтения отправляется WINDOW_UPDATE.
 */
final class Http2Session
{
    public const PORT = 443;
    private const STREAM_WINDOW = 4 * 1024 * 1024;
    private const CONNECTION_WINDOW = 16 * 1024 * 1024;
    private const UPDATE_EVERY = 1024 * 1024;

    private ?TlsConnection $tls = null;
    private bool $ready = false;
    private bool $failed = false;
    private string $buffer = '';
    private int $nextStream = 1;
    /** @var list<array{path: string, close: bool, done: \Closure}> запросы до установки соединения */
    private array $queue = [];
    /** @var array<int, array{path: string, close: bool, done: \Closure, status: string, body: string, sentAt: float, unacked: int}> */
    private array $streams = [];
    private int $connectionUnacked = 0;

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
        $tcp = $this->node->tcpOpen($address, self::PORT);
        if ($tcp === null) {
            $this->fail("нет маршрута до $address");

            return;
        }
        $this->tls = new TlsConnection($this->node, $tcp, false, $this->host, ['h2']);
        $this->tls->onConnected = function (): void {
            if ($this->tls->alpn() !== 'h2') {
                $this->fail('сервер не согласовал HTTP/2 (ALPN)');
                $this->tls->close();

                return;
            }
            $this->tls->send(Http2::PREFACE . Http2::settings([Http2::SETTINGS_INITIAL_WINDOW_SIZE => self::STREAM_WINDOW])
                . Http2::windowUpdate(0, self::CONNECTION_WINDOW - 65535));
            $this->ready = true;
            $this->sendQueued();
        };
        $this->tls->onData = $this->receive(...);
        $this->tls->onEof = fn() => $this->streams === [] ? $this->tls->close() : $this->fail('сервер закрыл соединение, не дослав ответ');
        $this->tls->onError = $this->fail(...);
        $tcp->connect();
    }

    private function sendQueued(): void
    {
        while ($this->ready && !$this->failed && $this->queue !== []) {
            $request = array_shift($this->queue);
            $stream = $this->nextStream;
            $this->nextStream += 2;
            $this->streams[$stream] = $request + ['status' => '', 'body' => '', 'sentAt' => $this->node->sim->now(), 'unacked' => 0];
            $headers = Http2::encodeHeaders([[':method', 'GET'], [':scheme', 'https'], [':authority', $this->host], [':path', $request['path']]]);
            $this->tls->send(Http2::frame(Http2::HEADERS, Http2::END_HEADERS | Http2::END_STREAM, $stream, $headers));
        }
    }

    private function receive(string $data): void
    {
        $this->buffer .= $data;
        foreach (Http2::split($this->buffer) as $frame) {
            $stream = $frame['stream'];
            match ($frame['type']) {
                Http2::SETTINGS => $frame['flags'] & Http2::ACK ? null : $this->tls->send(Http2::settings([], ack: true)),
                Http2::HEADERS => isset($this->streams[$stream]) ? $this->streams[$stream]['status'] = (Http2::decodeHeaders($frame['payload'])[':status'] ?? '') : null,
                Http2::DATA => $this->data($stream, $frame['payload'], (bool) ($frame['flags'] & Http2::END_STREAM)),
                Http2::GOAWAY => $this->fail('сервер прислал GOAWAY'),
                default => null,
            };
        }
    }

    private function data(int $stream, string $payload, bool $end): void
    {
        if (!isset($this->streams[$stream])) {
            return;
        }
        $request = &$this->streams[$stream];
        $request['body'] .= $payload;
        $request['unacked'] += strlen($payload);
        $this->connectionUnacked += strlen($payload);
        // окно потока и соединения возвращается пачками, как в браузерах
        if (!$end && $request['unacked'] >= self::UPDATE_EVERY) {
            $this->tls->send(Http2::windowUpdate($stream, $request['unacked']));
            $request['unacked'] = 0;
        }
        if ($this->connectionUnacked >= self::UPDATE_EVERY) {
            $this->tls->send(Http2::windowUpdate(0, $this->connectionUnacked));
            $this->connectionUnacked = 0;
        }
        if (!$end) {
            return;
        }
        $done = $request;
        unset($request, $this->streams[$stream]);
        $status = $done['status'] === '200' ? '200 OK' : ($done['status'] === '404' ? '404 Not Found' : $done['status']);
        ($done['done'])($status, $done['body'], $this->node->sim->now() - $done['sentAt']);
        if ($done['close'] && $this->streams === []) {
            $this->tls->send(Http2::frame(Http2::GOAWAY, 0, 0, pack('NN', 0, 0)));
            $this->tls->close();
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
