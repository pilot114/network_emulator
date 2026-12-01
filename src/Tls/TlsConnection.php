<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tls;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\TcpConnection;

/**
 * TLS 1.3 поверх TCP: записи (RFC 8446 §5). ClientHello и ServerHello идут открыто, дальше —
 * зашифрованные записи типа application_data, тип содержимого спрятан внутри. Для совместимости
 * со старыми посредниками обе стороны шлют ChangeCipherSpec.
 *
 * Интерфейс как у TcpConnection (onConnected, onData, onEof, onError, send, close), поэтому
 * HTTP/2 работает поверх него так же, как HTTP/1.1 поверх TCP. Секреты попадают в дамп,
 * и Wireshark расшифровывает трафик сам.
 */
final class TlsConnection
{
    private const HANDSHAKE = 22;
    private const CHANGE_CIPHER_SPEC = 20;
    private const ALERT = 21;
    private const APPLICATION_DATA = 23;
    private const MAX_RECORD = 16384;

    public \Closure $onConnected;
    /** @var \Closure(string): void */
    public \Closure $onData;
    public \Closure $onEof;
    /** @var \Closure(string): void */
    public \Closure $onError;

    private readonly TlsSession $session;
    private string $buffer = '';
    /** @var ?array{key: string, iv: string, seq: int} */
    private ?array $readKey = null;
    /** @var ?array{key: string, iv: string, seq: int} */
    private ?array $writeKey = null;
    /** @var ?array{key: string, iv: string, seq: int} ключ, который включится после Finished */
    private ?array $pendingKey = null;
    private bool $sentChangeCipherSpec = false;
    private bool $established = false;

    /** @param list<string> $alpn */
    public function __construct(
        private readonly IpNode $node,
        public readonly TcpConnection $tcp,
        bool $server,
        string $serverName,
        array $alpn,
    ) {
        $this->onConnected = $this->onData = $this->onEof = $this->onError = static function (): void {
        };
        $this->session = new TlsSession(
            $server,
            $node->sim->rng,
            $serverName,
            $alpn,
            null,
            $this->sendHandshake(...),
            $this->installKeys(...),
            $this->completed(...),
        );
        $tcp->noDelay = true;
        $tcp->onData = $this->receive(...);
        $tcp->onEof = fn() => ($this->onEof)();
        $tcp->onError = fn(string $reason) => ($this->onError)($reason);
        if (!$server) {
            $tcp->onConnected = $this->session->start(...);
        }
    }

    public function alpn(): ?string
    {
        return $this->session->alpn;
    }

    public function canSend(): bool
    {
        return $this->established && $this->tcp->canSend();
    }

    public function send(string $data): void
    {
        foreach (str_split($data, self::MAX_RECORD) as $chunk) {
            $this->record(self::APPLICATION_DATA, $chunk);
        }
    }

    public function close(): void
    {
        if ($this->tcp->canSend() && $this->writeKey !== null) {
            $this->record(self::ALERT, "\x01\x00"); // close_notify
        }
        $this->tcp->close();
    }

    private function sendHandshake(string $level, string $bytes): void
    {
        if ($level === 'initial') {
            $this->tcp->send($this->plainRecord(self::HANDSHAKE, $bytes));

            return;
        }
        if (!$this->sentChangeCipherSpec) {
            $this->sentChangeCipherSpec = true;
            $this->tcp->send($this->plainRecord(self::CHANGE_CIPHER_SPEC, "\x01"));
        }
        $this->record(self::HANDSHAKE, $bytes);
    }

    private function installKeys(string $level, string $client, string $server, string $clientRandom): void
    {
        $this->node->sim->secret(TlsSession::keylog($level, $client, $server, $clientRandom));
        $own = Tls13::trafficKeys($this->session->server ? $server : $client) + ['seq' => 0];
        $peer = Tls13::trafficKeys($this->session->server ? $client : $server) + ['seq' => 0];
        if ($level === 'handshake') {
            [$this->writeKey, $this->readKey] = [$own, $peer];
        } elseif ($this->session->server) {
            [$this->writeKey, $this->pendingKey] = [$own, $peer]; // читать данные клиента — после его Finished
        } else {
            [$this->readKey, $this->pendingKey] = [$peer, $own]; // писать данные — после своего Finished
        }
    }

    private function completed(): void
    {
        if ($this->session->server) {
            $this->readKey = $this->pendingKey;
        } else {
            $this->writeKey = $this->pendingKey;
        }
        $this->established = true;
        ($this->onConnected)();
    }

    private function receive(string $data): void
    {
        $this->buffer .= $data;
        while (strlen($this->buffer) >= 5) {
            ['type' => $type, 'length' => $length] = unpack('Ctype/x2/nlength', $this->buffer);
            if (strlen($this->buffer) < 5 + $length) {
                return;
            }
            $header = substr($this->buffer, 0, 5);
            $fragment = substr($this->buffer, 5, $length);
            $this->buffer = substr($this->buffer, 5 + $length);
            if ($type === self::HANDSHAKE) {
                $this->session->receive('initial', $fragment);
            } elseif ($type === self::APPLICATION_DATA && $this->readKey !== null) {
                $plaintext = Tls13::open($this->readKey['key'], $this->readKey['iv'], $this->readKey['seq']++, $header, $fragment);
                if ($plaintext === null) {
                    ($this->onError)('TLS: запись не прошла проверку целостности');
                    $this->tcp->close();

                    return;
                }
                $plaintext = rtrim($plaintext, "\0");
                $inner = ord($plaintext[strlen($plaintext) - 1]);
                $content = substr($plaintext, 0, -1);
                match ($inner) {
                    self::HANDSHAKE => $this->session->receive('handshake', $content),
                    self::APPLICATION_DATA => ($this->onData)($content),
                    default => null, // alert close_notify — дальше придёт FIN
                };
            }
        }
    }

    /** Зашифрованная запись: тип содержимого — последний байт открытого текста. */
    private function record(int $type, string $content): void
    {
        $key = &$this->writeKey;
        $length = strlen($content) + 1 + 16;
        $header = pack('Cnn', self::APPLICATION_DATA, 0x0303, $length);
        $this->tcp->send($header . Tls13::seal($key['key'], $key['iv'], $key['seq']++, $header, $content . chr($type)));
    }

    private function plainRecord(int $type, string $content): string
    {
        return pack('Cnn', $type, 0x0303, strlen($content)) . $content;
    }
}
