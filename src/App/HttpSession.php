<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\TcpConnection;
use Oleg\NetworkEmulator\Proto\Dns;
use Oleg\NetworkEmulator\Proto\Ip;
use Oleg\NetworkEmulator\Proto\Ip6;

/**
 * Клиентское HTTP/1.1-соединение: DNS, TCP и последовательные GET-запросы (keep-alive).
 * Ответ считается полученным, когда пришло Content-Length байт тела.
 *
 * У узла с IPv6 адрес выбирается по Happy Eyeballs (RFC 8305): запросы AAAA и A уходят
 * одновременно, IPv6 пробуется первым; если A пришла раньше, AAAA ждут ещё 50 мс, а если
 * соединение по IPv6 не установилось за 250 мс, параллельно пробуется IPv4. Побеждает то,
 * что соединилось первым, проигравшее соединение закрывается.
 */
final class HttpSession
{
    private const RESOLUTION_DELAY = 0.05;
    private const CONNECTION_ATTEMPT_DELAY = 0.25;

    private ?TcpConnection $connection = null;
    /** @var array<int, string|false|null> семейство → адрес (false — не найден, null — ждём ответ DNS) */
    private array $addresses = [4 => null, 6 => null];
    /** @var array<int, TcpConnection> попытки соединения по семействам */
    private array $attempts = [];
    /** @var array<int, true> семейства, которые уже пробовали */
    private array $tried = [];
    /** @var list<string> */
    private array $errors = [];
    private bool $happyEyeballs = false;
    private bool $connected = false;
    private bool $failed = false;
    private string $buffer = '';
    private ?int $headerLength = null;
    private int $bodyLength = 0;
    private string $status = '';
    /** @var list<array{path: string, close: bool, done: \Closure}> */
    private array $queue = [];
    /** @var array{path: string, close: bool, done: \Closure}|null */
    private ?array $current = null;
    private float $sentAt = 0.0;

    /** @param \Closure(string $reason): void $onError соединение не удалось или оборвалось */
    public function __construct(
        private readonly IpNode $node,
        private readonly string $host,
        private readonly int $port,
        private readonly \Closure $onError,
    ) {
        if (!$node->v6->hasGlobal() || Ip::isValid($host) || Ip6::isValid($host)) {
            $this->addresses = [4 => false, 6 => false];
            DnsClient::resolve($node, $host, function (?string $address, ?string $error): void {
                if ($address === null) {
                    $this->fail($error);
                } else {
                    $this->addresses[Ip6::is($address) ? 6 : 4] = $address;
                    $this->fallback();
                }
            });

            return;
        }
        $this->happyEyeballs = true;
        foreach ([6 => Dns::TYPE_AAAA, 4 => Dns::TYPE_A] as $family => $type) {
            DnsClient::resolve($node, $host, fn(?string $address, ?string $error) => $this->resolved($family, $address, $error), $type);
        }
    }

    private function resolved(int $family, ?string $address, ?string $error): void
    {
        $this->addresses[$family] = $address ?? false;
        if ($address === null) {
            $this->errors[] = $error;
        }
        if ($family === 4 && $address !== null && $this->addresses[6] === null) {
            // A пришла раньше AAAA: даём IPv6 ещё немного времени
            $this->node->sim->after(self::RESOLUTION_DELAY, $this->fallback(...));

            return;
        }
        $this->fallback();
    }

    /**
     * Следующая попытка: IPv6, затем IPv4 — из известных и ещё не испробованных адресов.
     * Пока идёт попытка, следующая начинается только по таймеру (Connection Attempt Delay).
     * Если пробовать нечего и ничего не ждём — ошибка.
     */
    private function fallback(bool $timer = false): void
    {
        if ($this->connection !== null || $this->failed || ($this->attempts !== [] && !$timer)) {
            return;
        }
        foreach ([6, 4] as $family) {
            if (is_string($this->addresses[$family]) && !isset($this->tried[$family])) {
                $this->attempt($family, $this->addresses[$family]);

                return;
            }
        }
        if ($this->attempts === [] && !in_array(null, $this->addresses, true)) {
            $this->fail(implode('; ', array_unique($this->errors)));
        }
    }

    private function attempt(int $family, string $address): void
    {
        $this->tried[$family] = true;
        $connection = $this->node->tcpOpen($address, $this->port);
        if ($connection === null) {
            $this->attemptFailed($family, "нет маршрута до $address");

            return;
        }
        $this->attempts[$family] = $connection;
        $connection->onConnected = fn() => $this->won($family, $connection);
        $connection->onError = fn(string $reason) => $this->connection === $connection ? $this->fail($reason) : $this->attemptFailed($family, $reason);
        $connection->connect();
        // следующее семейство — если это соединение не установится за 250 мс
        $this->node->sim->after(self::CONNECTION_ATTEMPT_DELAY, fn() => $this->fallback(timer: true));
    }

    private function attemptFailed(int $family, string $reason): void
    {
        unset($this->attempts[$family]);
        $this->errors[] = $reason;
        $this->fallback();
    }

    /** Первое установленное соединение побеждает, остальные попытки прекращаются. */
    private function won(int $family, TcpConnection $connection): void
    {
        foreach ($this->attempts as $other) {
            if ($other !== $connection) {
                $other->canSend() ? $other->close() : $other->abort();
            }
        }
        if ($this->happyEyeballs) {
            $this->node->log("Happy Eyeballs: соединение с {$this->host} по IPv$family ({$connection->remoteIp})");
        }
        $this->attempts = [];
        $this->connection = $connection;
        $connection->onData = $this->receive(...);
        $connection->onEof = function () use ($connection): void {
            $this->current === null ? $connection->close() : $this->fail('сервер закрыл соединение, не дослав ответ');
        };
        $this->connected = true;
        $this->sendNext();
    }

    /**
     * Ставит GET-запрос в очередь; $close — последний запрос, после ответа соединение закрывается.
     *
     * @param \Closure(string $status, string $body, float $elapsed): void $done
     */
    public function get(string $path, \Closure $done, bool $close = false): void
    {
        $this->queue[] = ['path' => $path, 'close' => $close, 'done' => $done];
        $this->sendNext();
    }

    private function sendNext(): void
    {
        if (!$this->connected || $this->failed || $this->current !== null || $this->queue === []) {
            return;
        }
        $this->current = array_shift($this->queue);
        $this->sentAt = $this->node->sim->now();
        $this->connection->send(
            "GET {$this->current['path']} HTTP/1.1\r\nHost: {$this->host}\r\nUser-Agent: network-emulator\r\n"
            . 'Connection: ' . ($this->current['close'] ? 'close' : 'keep-alive') . "\r\n\r\n",
        );
    }

    private function receive(string $data): void
    {
        $this->buffer .= $data;
        while ($this->current !== null) {
            if ($this->headerLength === null) {
                $end = strpos($this->buffer, "\r\n\r\n");
                if ($end === false) {
                    return;
                }
                $head = substr($this->buffer, 0, $end);
                if (!preg_match('~^HTTP/1\.[01] (\d{3}[^\r\n]*)~', $head, $status) || !preg_match('/^Content-Length:\s*(\d+)\s*$/im', $head, $length)) {
                    $this->fail('некорректный ответ сервера');

                    return;
                }
                $this->status = $status[1];
                $this->bodyLength = (int) $length[1];
                $this->headerLength = $end + 4;
            }
            if (strlen($this->buffer) < $this->headerLength + $this->bodyLength) {
                return; // тело ещё не пришло целиком
            }
            $body = substr($this->buffer, $this->headerLength, $this->bodyLength);
            $this->buffer = substr($this->buffer, $this->headerLength + $this->bodyLength);
            $this->headerLength = null;
            $request = $this->current;
            $this->current = null;
            ($request['done'])($this->status, $body, $this->node->sim->now() - $this->sentAt);
            if ($request['close']) {
                $this->connection->close();

                return;
            }
            $this->sendNext();
        }
    }

    private function fail(string $reason): void
    {
        if ($this->failed) {
            return;
        }
        $this->failed = true;
        $this->current = null;
        $this->queue = [];
        ($this->onError)($reason);
    }
}
