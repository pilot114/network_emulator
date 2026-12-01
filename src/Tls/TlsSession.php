<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tls;

use Random\Randomizer;

/**
 * Рукопожатие TLS 1.3 одной стороны, независимо от транспорта. Сообщения рукопожатия идут
 * на уровнях шифрования initial (открыто), handshake и application — TLS поверх TCP упаковывает
 * их в записи, QUIC — в кадры CRYPTO своих пакетов.
 *
 * Клиент: ClientHello → (ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished)
 * → Finished. Новые секреты сообщаются транспорту (и в журнал ключей для Wireshark) сразу.
 * Сертификат сервера клиент не проверяет: доверия в модели нет, проверяется только Finished.
 */
final class TlsSession
{
    public ?string $alpn = null;
    public bool $complete = false;
    public ?string $peerQuicParameters = null;
    public ?string $serverName = null;

    private string $transcript = '';
    /** @var array<string, string> уровень → накопленные байты рукопожатия */
    private array $buffers = ['initial' => '', 'handshake' => ''];
    private string $clientRandom = '';
    /** @var ?array{private: \OpenSSLAsymmetricKey, public: string} */
    private ?array $keyShare = null;
    private string $handshakeSecret = '';
    private string $clientHandshake = '';
    private string $serverHandshake = '';
    private string $masterSecret = '';

    /**
     * @param list<string> $protocols ALPN: протоколы клиента по предпочтению или поддерживаемые сервером
     * @param \Closure(string $level, string $bytes): void $send сообщения рукопожатия на уровне
     * @param \Closure(string $level, string $client, string $server, string $clientRandom): void $keys новые секреты
     * @param \Closure(): void $onComplete рукопожатие завершено
     */
    public function __construct(
        public readonly bool $server,
        private readonly Randomizer $rng,
        private readonly string $name,
        private readonly array $protocols,
        private readonly ?string $quicParameters,
        private readonly \Closure $send,
        private readonly \Closure $keys,
        private readonly \Closure $onComplete,
    ) {
    }

    /** Клиент начинает с ClientHello. */
    public function start(): void
    {
        $this->clientRandom = $this->rng->getBytes(32);
        $this->keyShare = Tls13::keyPair($this->rng->getBytes(32));
        $sessionId = $this->quicParameters === null ? $this->rng->getBytes(32) : ''; // режим совместимости только в TCP
        $hello = Tls13::clientHello($this->clientRandom, $sessionId, $this->name, $this->keyShare['public'], $this->protocols, $this->quicParameters);
        $this->transcript .= $hello;
        ($this->send)('initial', $hello);
    }

    /** Байты рукопожатия, пришедшие на уровне $level. */
    public function receive(string $level, string $bytes): void
    {
        $this->buffers[$level] = ($this->buffers[$level] ?? '') . $bytes;
        while (strlen($this->buffers[$level]) >= 4) {
            $length = unpack('N', "\0" . substr($this->buffers[$level], 1, 3))[1];
            if (strlen($this->buffers[$level]) < 4 + $length) {
                return;
            }
            $message = substr($this->buffers[$level], 0, 4 + $length);
            $this->buffers[$level] = substr($this->buffers[$level], 4 + $length);
            $this->server ? $this->serverMessage($message) : $this->clientMessage($message);
        }
    }

    private function serverMessage(string $message): void
    {
        $type = ord($message[0]);
        if ($type === Tls13::CLIENT_HELLO && $this->keyShare === null) {
            $hello = Tls13::parseHello($message);
            $this->clientRandom = $hello['random'];
            $this->serverName = $hello['serverName'];
            $this->peerQuicParameters = $hello['quic'];
            $this->alpn = array_values(array_intersect($hello['alpn'], $this->protocols))[0] ?? null;
            $this->transcript .= $message;
            $this->keyShare = Tls13::keyPair($this->rng->getBytes(32));
            $serverHello = Tls13::serverHello($this->rng->getBytes(32), $hello['sessionId'], $this->keyShare['public']);
            $this->transcript .= $serverHello;
            ($this->send)('initial', $serverHello);
            $this->handshakeKeys(Tls13::sharedSecret($this->keyShare['private'], $hello['keyShare']));
            $flight = Tls13::encryptedExtensions($this->alpn, $this->quicParameters) . Tls13::certificateMessage();
            $this->transcript .= $flight;
            $verify = Tls13::certificateVerify($this->transcript);
            $this->transcript .= $verify;
            $finished = Tls13::finished($this->serverHandshake, $this->transcript);
            $this->transcript .= $finished;
            ($this->send)('handshake', $flight . $verify . $finished);
            $this->applicationKeys();
        } elseif ($type === Tls13::FINISHED && !$this->complete) {
            $expected = Tls13::finished($this->clientHandshake, $this->transcript);
            if ($message === $expected) {
                $this->complete = true;
                ($this->onComplete)();
            }
        }
    }

    private function clientMessage(string $message): void
    {
        $type = ord($message[0]);
        if ($type === Tls13::SERVER_HELLO && $this->handshakeSecret === '') {
            $hello = Tls13::parseHello($message);
            $this->transcript .= $message;
            $this->handshakeKeys(Tls13::sharedSecret($this->keyShare['private'], $hello['keyShare']));

            return;
        }
        if ($type === Tls13::ENCRYPTED_EXTENSIONS) {
            $this->alpn = Tls13::parseAlpn($message);
            $this->peerQuicParameters = self::quicParameters($message);
        }
        if ($type === Tls13::FINISHED && !$this->complete) {
            if ($message !== Tls13::finished($this->serverHandshake, $this->transcript)) {
                return; // подделанное рукопожатие
            }
            $this->transcript .= $message;
            $this->applicationKeys();
            $finished = Tls13::finished($this->clientHandshake, $this->transcript);
            ($this->send)('handshake', $finished);
            $this->complete = true;
            ($this->onComplete)();

            return;
        }
        $this->transcript .= $message;
    }

    private function handshakeKeys(string $shared): void
    {
        $early = Tls13::extract('', str_repeat("\0", 32));
        $this->handshakeSecret = Tls13::extract(Tls13::deriveSecret($early, 'derived', ''), $shared);
        $this->clientHandshake = Tls13::deriveSecret($this->handshakeSecret, 'c hs traffic', $this->transcript);
        $this->serverHandshake = Tls13::deriveSecret($this->handshakeSecret, 's hs traffic', $this->transcript);
        $this->masterSecret = Tls13::extract(Tls13::deriveSecret($this->handshakeSecret, 'derived', ''), str_repeat("\0", 32));
        ($this->keys)('handshake', $this->clientHandshake, $this->serverHandshake, $this->clientRandom);
    }

    /** Секреты приложения — по стенограмме до Finished сервера включительно. */
    private function applicationKeys(): void
    {
        $client = Tls13::deriveSecret($this->masterSecret, 'c ap traffic', $this->transcript);
        $server = Tls13::deriveSecret($this->masterSecret, 's ap traffic', $this->transcript);
        ($this->keys)('application', $client, $server, $this->clientRandom);
    }

    private static function quicParameters(string $encryptedExtensions): ?string
    {
        $body = substr($encryptedExtensions, 6);
        for ($offset = 0; $offset + 4 <= strlen($body);) {
            ['type' => $type, 'length' => $length] = unpack('ntype/nlength', $body, $offset);
            if ($type === Tls13::EXT_QUIC_PARAMETERS) {
                return substr($body, $offset + 4, $length);
            }
            $offset += 4 + $length;
        }

        return null;
    }

    /** Строки журнала ключей (формат SSLKEYLOGFILE) для секретов уровня. */
    public static function keylog(string $level, string $client, string $server, string $clientRandom): string
    {
        $random = bin2hex($clientRandom);

        return $level === 'handshake'
            ? "CLIENT_HANDSHAKE_TRAFFIC_SECRET $random " . bin2hex($client) . "\nSERVER_HANDSHAKE_TRAFFIC_SECRET $random " . bin2hex($server) . "\n"
            : "CLIENT_TRAFFIC_SECRET_0 $random " . bin2hex($client) . "\nSERVER_TRAFFIC_SECRET_0 $random " . bin2hex($server) . "\n";
    }
}
