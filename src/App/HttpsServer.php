<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\TcpConnection;
use Oleg\NetworkEmulator\Proto\Http2;
use Oleg\NetworkEmulator\Tls\TlsConnection;

/**
 * HTTPS-сервер на TCP 443: TLS 1.3 и HTTP/2. Каждый запрос — свой поток; ответы идут кадрами
 * DATA по 16 КБ с учётом окон управления потоком (соединения и потока), как требует RFC 9113.
 */
final class HttpsServer
{
    private const DEFAULT_WINDOW = 65535;

    private string $buffer = '';
    private bool $preface = false;
    private int $connectionWindow = self::DEFAULT_WINDOW;
    private int $initialWindow = self::DEFAULT_WINDOW;
    /** @var array<int, array{body: string, offset: int, window: int}> ответы, ждущие окна */
    private array $pending = [];

    /** @param \Closure(string $path, string $client): array{0: string, 1: string, 2: string} $site */
    public static function listen(IpNode $node, \Closure $site): void
    {
        $node->tcpListen(Http2Session::PORT, static fn(TcpConnection $tcp) => new self($node, $tcp, $site));
    }

    private readonly TlsConnection $tls;

    private function __construct(private readonly IpNode $node, TcpConnection $tcp, private readonly \Closure $site)
    {
        $this->tls = new TlsConnection($node, $tcp, true, $node->name, ['h2']);
        $this->tls->onData = $this->receive(...);
        $this->tls->onEof = $this->tls->close(...);
        $tcp->onConnected = static function (): void {
        };
    }

    private function receive(string $data): void
    {
        $this->buffer .= $data;
        if (!$this->preface) {
            if (strlen($this->buffer) < strlen(Http2::PREFACE)) {
                return;
            }
            $this->buffer = substr($this->buffer, strlen(Http2::PREFACE));
            $this->preface = true;
            $this->tls->send(Http2::settings([]));
        }
        foreach (Http2::split($this->buffer) as $frame) {
            match ($frame['type']) {
                Http2::SETTINGS => $this->settings($frame),
                Http2::HEADERS => $this->request($frame['stream'], Http2::decodeHeaders($frame['payload'])),
                Http2::WINDOW_UPDATE => $this->windowUpdate($frame['stream'], unpack('N', $frame['payload'])[1] & 0x7FFFFFFF),
                default => null,
            };
        }
    }

    /** @param array{flags: int, payload: string} $frame */
    private function settings(array $frame): void
    {
        if ($frame['flags'] & Http2::ACK) {
            return;
        }
        foreach (str_split($frame['payload'], 6) as $setting) {
            if (strlen($setting) === 6 && unpack('n', $setting)[1] === Http2::SETTINGS_INITIAL_WINDOW_SIZE) {
                $value = unpack('N', $setting, 2)[1];
                foreach ($this->pending as &$stream) {
                    $stream['window'] += $value - $this->initialWindow;
                }
                unset($stream);
                $this->initialWindow = $value;
            }
        }
        $this->tls->send(Http2::settings([], ack: true));
        $this->flush();
    }

    /** @param array<string, string> $headers */
    private function request(int $stream, array $headers): void
    {
        $path = $headers[':path'] ?? '/';
        [$status, $type, $body] = ($this->site)($path, $this->tls->tcp->remoteIp);
        $this->node->log(sprintf('HTTPS: «GET %s» (HTTP/2, поток %d) от %s → %s, %s', $path, $stream, $this->tls->tcp->remoteIp, $status, Format::bytes(strlen($body))));
        $code = substr($status, 0, 3);
        $this->tls->send(Http2::frame(Http2::HEADERS, Http2::END_HEADERS, $stream, Http2::encodeHeaders([
            [':status', $code], ['content-type', $type], ['content-length', (string) strlen($body)], ['server', 'network-emulator'],
        ])));
        $this->pending[$stream] = ['body' => $body, 'offset' => 0, 'window' => $this->initialWindow];
        $this->flush();
    }

    private function windowUpdate(int $stream, int $increment): void
    {
        if ($stream === 0) {
            $this->connectionWindow += $increment;
        } elseif (isset($this->pending[$stream])) {
            $this->pending[$stream]['window'] += $increment;
        }
        $this->flush();
    }

    /** Кадры DATA, сколько позволяют окна; потоки чередуются по кадру. */
    private function flush(): void
    {
        $progress = true;
        while ($progress && $this->tls->canSend()) {
            $progress = false;
            foreach ($this->pending as $id => &$stream) {
                $size = min(Http2::MAX_FRAME, strlen($stream['body']) - $stream['offset'], $stream['window'], $this->connectionWindow);
                $last = $stream['offset'] + $size === strlen($stream['body']);
                if ($size <= 0 && !$last) {
                    continue;
                }
                $this->tls->send(Http2::frame(Http2::DATA, $last ? Http2::END_STREAM : 0, $id, substr($stream['body'], $stream['offset'], $size)));
                $stream['offset'] += $size;
                $stream['window'] -= $size;
                $this->connectionWindow -= $size;
                $progress = true;
                if ($last) {
                    unset($this->pending[$id]);
                }
            }
            unset($stream);
        }
    }
}
