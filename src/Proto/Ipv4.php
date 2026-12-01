<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * IPv4-пакет без опций. Фрагмент несёт смещение данных (в байтах, кратно 8) и флаг MF;
 * флаг DF запрещает маршрутизаторам фрагментировать пакет (на нём основан Path MTU Discovery).
 */
final class Ipv4
{
    public const ICMP = 1;
    public const TCP = 6;
    public const UDP = 17;
    public const HEADER = 20;
    private const DONT_FRAGMENT = 0x4000;
    private const MORE_FRAGMENTS = 0x2000;

    public function __construct(
        public readonly string $src,
        public readonly string $dst,
        public readonly int $protocol,
        public readonly string $payload,
        public int $ttl = 64,
        public readonly int $id = 0,
        public readonly bool $dontFragment = false,
        public readonly int $offset = 0,
        public readonly bool $moreFragments = false,
    ) {
    }

    public function encode(): string
    {
        $flags = ($this->dontFragment ? self::DONT_FRAGMENT : 0) | ($this->moreFragments ? self::MORE_FRAGMENTS : 0) | ($this->offset >> 3);
        $header = pack('CCnnnCCn', 0x45, 0, self::HEADER + strlen($this->payload), $this->id, $flags, $this->ttl, $this->protocol, 0)
            . inet_pton($this->src) . inet_pton($this->dst);

        return substr_replace($header, pack('n', Checksum::compute($header)), 10, 2) . $this->payload;
    }

    public function length(): int
    {
        return self::HEADER + strlen($this->payload);
    }

    public function isFragment(): bool
    {
        return $this->offset > 0 || $this->moreFragments;
    }

    /**
     * Фрагменты для канала с данным MTU: данные режутся на куски, кратные 8 байтам.
     *
     * @return list<self>
     */
    public function fragment(int $mtu): array
    {
        $size = intdiv($mtu - self::HEADER, 8) * 8;
        $fragments = [];
        for ($start = 0; $start < strlen($this->payload); $start += $size) {
            $last = $start + $size >= strlen($this->payload);
            $fragments[] = new self(
                $this->src, $this->dst, $this->protocol, substr($this->payload, $start, $size), $this->ttl, $this->id,
                false, $this->offset + $start, !$last || $this->moreFragments,
            );
        }

        return $fragments;
    }

    /** Допускает усечённые данные — так ICMP цитирует заголовок исходного пакета. */
    public static function decode(string $data): self
    {
        if (strlen($data) < self::HEADER || ord($data[0]) >> 4 !== 4) {
            throw new \UnexpectedValueException('IPv4: некорректный заголовок');
        }
        $h = unpack('Cvihl/Ctos/nlength/nid/nfrag/Cttl/Cprotocol', $data);
        $headerLength = ($h['vihl'] & 0x0F) * 4;

        return new self(
            inet_ntop(substr($data, 12, 4)),
            inet_ntop(substr($data, 16, 4)),
            $h['protocol'],
            substr($data, $headerLength, max(0, $h['length'] - $headerLength)),
            $h['ttl'],
            $h['id'],
            (bool) ($h['frag'] & self::DONT_FRAGMENT),
            ($h['frag'] & 0x1FFF) << 3,
            (bool) ($h['frag'] & self::MORE_FRAGMENTS),
        );
    }
}
