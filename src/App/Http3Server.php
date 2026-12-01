<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Http3;
use Oleg\NetworkEmulator\Quic\QuicConnection;
use Oleg\NetworkEmulator\Quic\QuicServer;

/** HTTP/3-сервер на UDP 443: на каждый поток запроса — ответ HEADERS и DATA в том же потоке. */
final class Http3Server
{
    /** @var array<int, string> поток → накопленные данные запроса */
    private array $requests = [];

    /** @param \Closure(string $path, string $client): array{0: string, 1: string, 2: string} $site */
    public static function listen(IpNode $node, \Closure $site): void
    {
        QuicServer::listen($node, Http3Session::PORT, static fn(QuicConnection $quic) => new self($node, $quic, $site));
    }

    private function __construct(private readonly IpNode $node, private readonly QuicConnection $quic, private readonly \Closure $site)
    {
        $quic->onConnected = fn() => $quic->send($quic->openStream(false), Http3::controlStream());
        $quic->onStream = $this->receive(...);
    }

    private function receive(int $id, string $data, bool $fin): void
    {
        if ($id % 4 !== 0) {
            return; // однонаправленные потоки клиента: управляющий и QPACK
        }
        $this->requests[$id] = ($this->requests[$id] ?? '') . $data;
        if (!$fin) {
            return;
        }
        $buffer = $this->requests[$id];
        unset($this->requests[$id]);
        $path = '/';
        foreach (Http3::split($buffer) as $frame) {
            if ($frame['type'] === Http3::HEADERS) {
                $path = Http3::decodeHeaders($frame['payload'])[':path'] ?? '/';
            }
        }
        [$status, $type, $body] = ($this->site)($path, $this->quic->remoteIp);
        $this->node->log(sprintf('HTTP/3: «GET %s» (QUIC, поток %d) от %s → %s, %s', $path, $id, $this->quic->remoteIp, $status, Format::bytes(strlen($body))));
        $response = Http3::headers([
            [':status', substr($status, 0, 3)], ['content-type', $type], ['content-length', (string) strlen($body)], ['server', 'network-emulator'],
        ]) . Http3::frame(Http3::DATA, $body);
        $this->quic->send($id, $response, fin: true);
    }
}
