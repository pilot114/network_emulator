<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * IPv6-пакет (RFC 8200). Поля названы как у Ipv4 (protocol — Next Header, ttl — Hop Limit),
 * поэтому доставка в UDP и TCP общая для обоих семейств. Из заголовков расширения —
 * только Fragment (44): если он есть, protocol — Next Header после него.
 */
final class Ipv6
{
    public const ICMP = 58;
    public const FRAGMENT = 44;

    /** @param ?array{offset: int, more: bool, id: int} $fragment заголовок фрагментации */
    public function __construct(
        public readonly string $src,
        public readonly string $dst,
        public readonly int $protocol,
        public readonly string $payload,
        public int $ttl = 64,
        public readonly ?array $fragment = null,
    ) {
    }

    public function encode(): string
    {
        $payload = $this->payload;
        $next = $this->protocol;
        if ($this->fragment !== null) {
            $payload = pack('CCnN', $this->protocol, 0, ($this->fragment['offset'] << 3) | ($this->fragment['more'] ? 1 : 0), $this->fragment['id']) . $payload;
            $next = self::FRAGMENT;
        }

        return pack('NnCC', 6 << 28, strlen($payload), $next, $this->ttl) . inet_pton($this->src) . inet_pton($this->dst) . $payload;
    }

    /** Допускает усечённые данные — так ICMPv6 цитирует исходный пакет. */
    public static function decode(string $data): self
    {
        if (strlen($data) < 40 || ord($data[0]) >> 4 !== 6) {
            throw new \UnexpectedValueException('IPv6: некорректный заголовок');
        }
        $h = unpack('Nfirst/nlength/Cnext/Chops', $data);
        $payload = substr($data, 40, $h['length']);
        $next = $h['next'];
        $fragment = null;
        if ($next === self::FRAGMENT && strlen($payload) >= 8) {
            $f = unpack('Cnext/Creserved/noffset/Nid', $payload);
            $fragment = ['offset' => $f['offset'] >> 3, 'more' => (bool) ($f['offset'] & 1), 'id' => $f['id']];
            $next = $f['next'];
            $payload = substr($payload, 8);
        }

        return new self(inet_ntop(substr($data, 8, 16)), inet_ntop(substr($data, 24, 16)), $next, $payload, $h['hops'], $fragment);
    }
}
