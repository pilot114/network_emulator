<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Ipv4;

/**
 * Туннель между двумя маршрутизаторами — виртуальный канал поверх IP-сети (underlay).
 *
 * Пакет, ушедший в туннельный интерфейс, упаковывается во внешний IPv4-пакет между конечными
 * точками туннеля и идёт по обычным маршрутам; на другом конце распаковывается и принимается
 * так, будто пришёл по каналу. Режимы:
 * - GRE (RFC 2784): заголовок 4 байта, внутренний пакет виден на любом канале по пути;
 * - IPsec ESP в туннельном режиме (RFC 4303) с AES-128-GCM (RFC 4106) и ключами, заданными вручную:
 *   снаружи виден только SPI и номер пакета, содержимое зашифровано.
 *
 * В дампе туннель — отдельный интерфейс с «сырыми» IP-пакетами (как захват на tun0), время в пути
 * — от упаковки до распаковки. Накладные расходы уменьшают MTU туннеля: 1476 у GRE, 1438 у ESP.
 */
final class Tunnel
{
    public const LINKTYPE_RAW = 101;
    public const GRE = 47;
    public const ESP = 50;
    /** MTU туннеля по умолчанию при MTU 1500 по пути. */
    public const MTU = ['gre' => 1476, 'ipsec' => 1438];
    private const SPI_BASE = 0x1000;

    /** @var array<string, float> хеш внутреннего пакета → момент упаковки (для времени в пути) */
    private array $sent = [];
    /** @var array{0: int, 1: int} номера пакетов ESP по направлениям */
    private array $sequence = [0, 0];

    /**
     * @param array{0: string, 1: string} $endpoints внешние адреса концов a и b
     * @param string $key 20 байт: ключ AES-128 и соль GCM (для ipsec)
     */
    public function __construct(
        private readonly Link $link,
        public readonly string $mode,
        public readonly array $endpoints,
        public readonly string $key,
        private readonly int $index,
    ) {
        foreach ([0, 1] as $side) {
            $node = $this->node($side);
            $node->ipListen($mode === 'gre' ? self::GRE : self::ESP, $this->receive(...));
        }
    }

    /** SPI направления: отличается для каждого туннеля и стороны. */
    public function spi(int $direction): int
    {
        return self::SPI_BASE + $this->index * 2 + $direction;
    }

    public function describe(): string
    {
        $text = ($this->mode === 'gre' ? 'туннель GRE' : 'туннель IPsec ESP AES-128-GCM') . " {$this->endpoints[0]} ⇄ {$this->endpoints[1]}";
        if ($this->mode === 'ipsec') {
            $text .= sprintf(', SPI 0x%x и 0x%x, ключ и соль 0x%s', $this->spi(0), $this->spi(1), bin2hex($this->key));
        }

        return "$text, MTU {$this->link->mtu}";
    }

    /** Кадр ушёл в туннельный порт: упаковываем внутренний IP-пакет и шлём концу туннеля. */
    public function send(Port $from, string $frame): void
    {
        $direction = $from === $this->link->a ? 0 : 1;
        $node = $this->node($direction);
        $ethernet = Ethernet::decode($frame);
        $inner = self::unpadded($ethernet);
        $this->sent[md5($inner)] = $node->sim->now();
        $payload = $this->mode === 'gre'
            ? pack('nn', 0, $ethernet->type) . $inner
            : $this->seal($direction, $inner, $ethernet->type === Ethernet::IPV6 ? 41 : 4);
        $node->sendIp($this->endpoints[$direction], $this->endpoints[1 - $direction], $this->mode === 'gre' ? self::GRE : self::ESP, $payload);
    }

    private function receive(Ipv4 $packet): void
    {
        $direction = $packet->src === $this->endpoints[0] ? 0 : 1;
        if ($packet->src !== $this->endpoints[$direction] || $packet->dst !== $this->endpoints[1 - $direction]) {
            return;
        }
        if ($this->mode === 'gre') {
            $type = unpack('n', $packet->payload, 2)[1];
            $inner = substr($packet->payload, 4);
        } else {
            [$inner, $next] = $this->open($direction, $packet->payload) ?? [null, 0];
            if ($inner === null) {
                return; // не сошлась проверка целостности — пакет подделан или искажён
            }
            $type = $next === 41 ? Ethernet::IPV6 : Ethernet::IPV4;
        }
        $from = $direction === 0 ? $this->link->a : $this->link->b;
        $to = $this->link->other($from);
        $now = $to->node->sim->now();
        $sentAt = $this->sent[md5($inner)] ?? $now;
        unset($this->sent[md5($inner)]);
        $frame = (new Ethernet($to->mac, $from->mac, $type, $inner))->encode();
        $to->node->sim->frame(new Transmission($this->link, $from, $inner, $now - $sentAt));
        $to->node->receive($to, $frame);
    }

    /** ESP: SPI, номер, IV, шифротекст (пакет, дополнение, длина дополнения, next header), ICV. */
    private function seal(int $direction, string $inner, int $next): string
    {
        $spi = $this->spi($direction);
        $sequence = ++$this->sequence[$direction];
        // дополнение 1, 2, 3… до кратности 4 вместе с полями длины дополнения и next header
        $padding = (4 - (strlen($inner) + 2) % 4) % 4;
        $plaintext = $inner . ($padding > 0 ? implode('', array_map(chr(...), range(1, $padding))) : '') . pack('CC', $padding, $next);
        $iv = pack('J', $sequence); // уникален для ключа: номер пакета
        $aad = pack('NN', $spi, $sequence);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-128-gcm', substr($this->key, 0, 16), OPENSSL_RAW_DATA, substr($this->key, 16, 4) . $iv, $tag, $aad, 16);

        return $aad . $iv . $ciphertext . $tag;
    }

    /** @return ?array{0: string, 1: int} внутренний пакет и next header */
    private function open(int $direction, string $payload): ?array
    {
        if (strlen($payload) < 8 + 8 + 2 + 16 || unpack('N', $payload)[1] !== $this->spi($direction)) {
            return null;
        }
        $aad = substr($payload, 0, 8);
        $iv = substr($payload, 8, 8);
        $plaintext = openssl_decrypt(substr($payload, 16, -16), 'aes-128-gcm', substr($this->key, 0, 16), OPENSSL_RAW_DATA, substr($this->key, 16, 4) . $iv, substr($payload, -16), $aad);
        if ($plaintext === false || strlen($plaintext) < 2) {
            return null;
        }
        $padding = ord($plaintext[strlen($plaintext) - 2]);

        return [substr($plaintext, 0, strlen($plaintext) - 2 - $padding), ord($plaintext[strlen($plaintext) - 1])];
    }

    private function node(int $side): IpNode
    {
        $node = ($side === 0 ? $this->link->a : $this->link->b)->node;
        assert($node instanceof IpNode);

        return $node;
    }

    private static function unpadded(Ethernet $ethernet): string
    {
        $payload = $ethernet->payload;
        $length = match ($ethernet->type) {
            Ethernet::IPV4 => unpack('n', $payload, 2)[1],
            Ethernet::IPV6 => 40 + unpack('n', $payload, 4)[1],
            default => strlen($payload),
        };

        return substr($payload, 0, $length);
    }
}
