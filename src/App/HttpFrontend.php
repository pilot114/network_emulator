<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\TcpConnection;

/**
 * HTTP/1.1-сервер с асинхронным ответом — основа балансировщика и узла CDN: обработчик получает
 * путь и функцию ответа, а ответить может позже, сходив за содержимым на другой сервер.
 * Запросы одного соединения обслуживаются по очереди (keep-alive).
 */
final class HttpFrontend
{
    private string $buffer = '';
    private bool $busy = false;
    /** @var list<array{path: string, close: bool}> */
    private array $queue = [];

    /**
     * @param \Closure(string $path, string $client, \Closure(string $status, string $body, array<string, string> $headers): void $respond): void $handler
     */
    public static function listen(IpNode $node, int $port, \Closure $handler): void
    {
        $node->tcpListen($port, static fn(TcpConnection $connection) => new self($connection, $handler));
    }

    private function __construct(private readonly TcpConnection $connection, private readonly \Closure $handler)
    {
        $connection->onData = $this->receive(...);
        $connection->onEof = fn() => $this->busy ? null : $connection->close();
    }

    private function receive(string $data): void
    {
        $this->buffer .= $data;
        while (($end = strpos($this->buffer, "\r\n\r\n")) !== false) {
            $head = substr($this->buffer, 0, $end);
            $this->buffer = substr($this->buffer, $end + 4);
            $path = preg_match('~^GET (/\S*) HTTP/1\.[01]~', $head, $m) ? $m[1] : '/';
            $this->queue[] = ['path' => $path, 'close' => preg_match('/^Connection:\s*close\s*$/im', $head) === 1];
        }
        $this->next();
    }

    private function next(): void
    {
        if ($this->busy || $this->queue === []) {
            return;
        }
        $this->busy = true;
        $request = array_shift($this->queue);
        ($this->handler)($request['path'], $this->connection->remoteIp, function (string $status, string $body, array $headers) use ($request): void {
            $this->busy = false;
            if (!$this->connection->canSend()) {
                return;
            }
            $extra = '';
            foreach ($headers as $name => $value) {
                $extra .= "$name: $value\r\n";
            }
            $this->connection->send(
                "HTTP/1.1 $status\r\nServer: network-emulator\r\n{$extra}Content-Length: " . strlen($body)
                . "\r\nConnection: " . ($request['close'] ? 'close' : 'keep-alive') . "\r\n\r\n" . $body,
            );
            $request['close'] ? $this->connection->close() : $this->next();
        });
    }
}
