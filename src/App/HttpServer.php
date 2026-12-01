<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\TcpConnection;

/**
 * HTTP/1.1-сервер: GET-запросы по одному соединению (keep-alive), пока клиент
 * не попросит «Connection: close». Содержимое отдаёт обработчик сайта.
 */
final class HttpServer
{
    private string $buffer = '';
    private bool $closed = false;

    /**
     * @param \Closure(string $path, string $client): array{0: string, 1: string, 2: string} $site
     *        статус, Content-Type и тело ответа на GET $path
     */
    public static function listen(IpNode $node, int $port, \Closure $site): void
    {
        $node->tcpListen($port, static fn(TcpConnection $connection) => new self($node, $connection, $site));
    }

    private function __construct(
        private readonly IpNode $node,
        private readonly TcpConnection $connection,
        private readonly \Closure $site,
    ) {
        $connection->onData = $this->receive(...);
        $connection->onEof = $connection->close(...);
        $connection->onError = fn(string $reason) => $node->log("HTTP: соединение с {$connection->remoteIp} оборвано: $reason");
    }

    private function receive(string $data): void
    {
        $this->buffer .= $data;
        while (!$this->closed && ($end = strpos($this->buffer, "\r\n\r\n")) !== false) {
            $head = substr($this->buffer, 0, $end);
            $this->buffer = substr($this->buffer, $end + 4);
            $this->respond($head);
        }
    }

    private function respond(string $head): void
    {
        $requestLine = strstr($head . "\r\n", "\r\n", true);
        $close = preg_match('/^Connection:\s*close\s*$/im', $head) === 1;
        if (!preg_match('~^(\S+) (/\S*) HTTP/1\.([01])$~', $requestLine, $m)) {
            [$status, $type, $body] = ['400 Bad Request', 'text/plain; charset=utf-8', "bad request\n"];
            $close = true;
        } elseif ($m[1] !== 'GET') {
            [$status, $type, $body] = ['405 Method Not Allowed', 'text/plain; charset=utf-8', "method not allowed\n"];
        } else {
            $close = $close || ($m[3] === '0' && preg_match('/^Connection:\s*keep-alive\s*$/im', $head) !== 1);
            [$status, $type, $body] = ($this->site)($m[2], $this->connection->remoteIp);
        }
        $shown = mb_strlen($requestLine) > 90 ? mb_substr($requestLine, 0, 89) . '…' : $requestLine;
        $this->node->log(sprintf('HTTP: «%s» от %s → %s, %s', $shown, $this->connection->remoteIp, $status, Format::bytes(strlen($body))));
        $this->connection->send(
            "HTTP/1.1 $status\r\nServer: network-emulator\r\nContent-Type: $type\r\nContent-Length: " . strlen($body)
            . "\r\nConnection: " . ($close ? 'close' : 'keep-alive') . "\r\n\r\n" . $body,
        );
        if ($close) {
            $this->closed = true;
            $this->connection->close();
        }
    }
}
