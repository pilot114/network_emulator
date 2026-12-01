<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

final class Icmp
{
    public const ECHO_REPLY = 0;
    public const UNREACHABLE = 3;
    public const ECHO_REQUEST = 8;
    public const TIME_EXCEEDED = 11;

    public const NET_UNREACHABLE = 0;
    public const HOST_UNREACHABLE = 1;
    public const PORT_UNREACHABLE = 3;
    public const FRAGMENTATION_NEEDED = 4;
    public const ADMIN_PROHIBITED = 13;

    /** @param string $rest вторые 4 байта заголовка (для echo — идентификатор и номер) */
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

    /**
     * Сообщение об ошибке цитирует заголовок исходного пакета и первые 8 байт его данных.
     *
     * @param int $mtu MTU следующего хопа для fragmentation needed (RFC 1191)
     */
    public static function error(int $type, int $code, string $originalPacket, int $mtu = 0): self
    {
        return new self($type, $code, pack('nn', 0, $mtu), substr($originalPacket, 0, 28));
    }

    /** MTU из fragmentation needed — для Path MTU Discovery; null — это другое сообщение. */
    public function nextHopMtu(): ?int
    {
        return $this->type === self::UNREACHABLE && $this->code === self::FRAGMENTATION_NEEDED ? unpack('n', $this->rest, 2)[1] : null;
    }

    public function id(): int
    {
        return unpack('n', $this->rest)[1];
    }

    public function seq(): int
    {
        return unpack('n', $this->rest, 2)[1];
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

    public function isError(): bool
    {
        return $this->type === self::UNREACHABLE || $this->type === self::TIME_EXCEEDED;
    }

    /** Процитированный в сообщении об ошибке исходный пакет (данные усечены до 8 байт). */
    public function original(): Ipv4
    {
        return Ipv4::decode($this->data);
    }

    public function errorText(): string
    {
        return match ([$this->type, $this->code]) {
            [self::TIME_EXCEEDED, 0] => 'time exceeded (TTL истёк)',
            [self::UNREACHABLE, self::NET_UNREACHABLE] => 'net unreachable',
            [self::UNREACHABLE, self::HOST_UNREACHABLE] => 'host unreachable',
            [self::UNREACHABLE, self::PORT_UNREACHABLE] => 'port unreachable',
            [self::UNREACHABLE, self::FRAGMENTATION_NEEDED] => "fragmentation needed (MTU {$this->nextHopMtu()})",
            [self::UNREACHABLE, self::ADMIN_PROHIBITED] => 'communication administratively prohibited',
            default => "type {$this->type} code {$this->code}",
        };
    }

    public function encode(): string
    {
        $message = pack('CCn', $this->type, $this->code, 0) . $this->rest . $this->data;

        return substr_replace($message, pack('n', Checksum::compute($message)), 2, 2);
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 8) {
            throw new \UnexpectedValueException('ICMP: сообщение короче 8 байт');
        }

        return new self(ord($data[0]), ord($data[1]), substr($data, 4, 4), substr($data, 8));
    }
}
