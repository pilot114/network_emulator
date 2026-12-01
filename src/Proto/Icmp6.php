<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * ICMPv6 (RFC 4443) и Neighbor Discovery (RFC 4861): echo, ошибки, RS, RA, NS, NA.
 * Методы совпадают по смыслу с Icmp, поэтому ping и traceroute работают с обоими семействами.
 */
final class Icmp6
{
    public const UNREACHABLE = 1;
    public const PACKET_TOO_BIG = 2;
    public const TIME_EXCEEDED = 3;
    public const ECHO_REQUEST = 128;
    public const ECHO_REPLY = 129;
    public const ROUTER_SOLICITATION = 133;
    public const ROUTER_ADVERTISEMENT = 134;
    public const NEIGHBOR_SOLICITATION = 135;
    public const NEIGHBOR_ADVERTISEMENT = 136;

    public const NO_ROUTE = 0;
    public const PORT_UNREACHABLE = 4;
    private const OPTION_SOURCE_LLADDR = 1;
    private const OPTION_TARGET_LLADDR = 2;
    private const OPTION_PREFIX = 3;
    private const OPTION_MTU = 5;
    /** Минимальный MTU IPv6: ошибка цитирует исходный пакет, не превышая его. */
    private const MIN_MTU = 1280;

    /** @param string $rest 4 байта после контрольной суммы */
    public function __construct(
        public readonly int $type,
        public readonly int $code,
        public readonly string $rest,
        public readonly string $data = '',
    ) {
    }

    public static function echo(int $type, int $id, int $seq, string $data): self
    {
        return new self($type, 0, pack('nn', $id, $seq), $data);
    }

    public static function error(int $type, int $code, string $originalPacket, int $mtu = 0): self
    {
        return new self($type, $code, pack('N', $mtu), substr($originalPacket, 0, self::MIN_MTU - 48));
    }

    public static function routerSolicitation(string $mac): self
    {
        return new self(self::ROUTER_SOLICITATION, 0, "\0\0\0\0", self::option(self::OPTION_SOURCE_LLADDR, $mac));
    }

    /** RA: время жизни маршрутизатора по умолчанию и префикс для SLAAC (флаги L и A). */
    public static function routerAdvertisement(string $mac, string $prefix, int $length, int $mtu): self
    {
        $prefixInfo = pack('CCNNN', $length, 0xC0, 2592000, 604800, 0) . substr(Ip6::network($prefix, $length), 0, 16);

        return new self(
            self::ROUTER_ADVERTISEMENT,
            0,
            pack('CCn', 64, 0, 1800),
            pack('NN', 0, 0) . self::option(self::OPTION_SOURCE_LLADDR, $mac) . self::option(self::OPTION_MTU, pack('nN', 0, $mtu))
                . self::option(self::OPTION_PREFIX, $prefixInfo),
        );
    }

    /** NS: кто имеет $target? Без адреса отправителя (DAD) опции с MAC нет. */
    public static function neighborSolicitation(string $target, ?string $mac): self
    {
        return new self(self::NEIGHBOR_SOLICITATION, 0, "\0\0\0\0", inet_pton($target) . ($mac === null ? '' : self::option(self::OPTION_SOURCE_LLADDR, $mac)));
    }

    public static function neighborAdvertisement(string $target, string $mac, bool $router, bool $solicited): self
    {
        $flags = ($router ? 0x80 : 0) | ($solicited ? 0x40 : 0) | 0x20; // R, S, O

        return new self(self::NEIGHBOR_ADVERTISEMENT, 0, pack('CCn', $flags, 0, 0), inet_pton($target) . self::option(self::OPTION_TARGET_LLADDR, $mac));
    }

    public function encode(string $src, string $dst): string
    {
        $message = pack('CCn', $this->type, $this->code, 0) . $this->rest . $this->data;
        $sum = Checksum::compute(Checksum::pseudoHeader($src, $dst, Ipv6::ICMP, strlen($message)) . $message);

        return substr_replace($message, pack('n', $sum), 2, 2);
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 8) {
            throw new \UnexpectedValueException('ICMPv6: сообщение короче 8 байт');
        }

        return new self(ord($data[0]), ord($data[1]), substr($data, 4, 4), substr($data, 8));
    }

    public function id(): int
    {
        return unpack('n', $this->rest)[1];
    }

    public function seq(): int
    {
        return unpack('n', $this->rest, 2)[1];
    }

    public function isError(): bool
    {
        return $this->type < 128;
    }

    public function isEchoReply(): bool
    {
        return $this->type === self::ECHO_REPLY;
    }

    public function isTimeExceeded(): bool
    {
        return $this->type === self::TIME_EXCEEDED;
    }

    public function isPortUnreachable(): bool
    {
        return $this->type === self::UNREACHABLE && $this->code === self::PORT_UNREACHABLE;
    }

    public function isNdp(): bool
    {
        return $this->type >= self::ROUTER_SOLICITATION && $this->type <= self::NEIGHBOR_ADVERTISEMENT;
    }

    /** MTU следующего хопа из Packet Too Big. */
    public function mtu(): int
    {
        return unpack('N', $this->rest)[1];
    }

    /** MTU из Packet Too Big — для Path MTU Discovery; null — это другое сообщение. */
    public function nextHopMtu(): ?int
    {
        return $this->type === self::PACKET_TOO_BIG ? $this->mtu() : null;
    }

    public function original(): Ipv6
    {
        return Ipv6::decode($this->data);
    }

    public function errorText(): string
    {
        return match ([$this->type, $this->code]) {
            [self::TIME_EXCEEDED, 0] => 'time exceeded (hop limit истёк)',
            [self::UNREACHABLE, self::NO_ROUTE] => 'no route to destination',
            [self::UNREACHABLE, 1] => 'administratively prohibited',
            [self::UNREACHABLE, 3] => 'address unreachable',
            [self::UNREACHABLE, self::PORT_UNREACHABLE] => 'port unreachable',
            [self::PACKET_TOO_BIG, 0] => "packet too big (MTU {$this->mtu()})",
            default => "type {$this->type} code {$this->code}",
        };
    }

    /** Целевой адрес NS и NA. */
    public function target(): string
    {
        return inet_ntop(substr($this->data, 0, 16));
    }

    /** MAC из опции source/target link-layer address. */
    public function linkAddress(): ?string
    {
        $options = $this->options();

        return $options[self::OPTION_SOURCE_LLADDR] ?? $options[self::OPTION_TARGET_LLADDR] ?? null;
    }

    /** @return ?array{prefix: string, length: int} префикс из RA */
    public function prefix(): ?array
    {
        $info = $this->options()[self::OPTION_PREFIX] ?? null;

        return $info === null || strlen($info) < 30 ? null : ['prefix' => inet_ntop(substr($info, 14, 16)), 'length' => ord($info[0])];
    }

    public function isRouterFlag(): bool
    {
        return (ord($this->rest[0]) & 0x80) !== 0;
    }

    /** @return array<int, string> тип опции → значение (без заголовка опции) */
    private function options(): array
    {
        $offset = match ($this->type) {
            self::ROUTER_SOLICITATION => 0,
            self::ROUTER_ADVERTISEMENT => 8,
            self::NEIGHBOR_SOLICITATION, self::NEIGHBOR_ADVERTISEMENT => 16,
            default => strlen($this->data),
        };
        $options = [];
        while ($offset + 2 <= strlen($this->data)) {
            $type = ord($this->data[$offset]);
            $length = ord($this->data[$offset + 1]) * 8;
            if ($length === 0) {
                break;
            }
            $options[$type] ??= substr($this->data, $offset + 2, $length - 2);
            $offset += $length;
        }

        return $options;
    }

    private static function option(int $type, string $value): string
    {
        $length = intdiv(strlen($value) + 2 + 7, 8) * 8;

        return str_pad(chr($type) . chr($length / 8) . $value, $length, "\0");
    }
}
