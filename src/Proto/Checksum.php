<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** Контрольная сумма Интернета (RFC 1071). */
final class Checksum
{
    public static function compute(string $data): int
    {
        if (strlen($data) % 2 === 1) {
            $data .= "\0";
        }
        $sum = array_sum(unpack('n*', $data) ?: []);
        while ($sum >> 16) {
            $sum = ($sum & 0xFFFF) + ($sum >> 16);
        }

        return ~$sum & 0xFFFF;
    }

    /** Псевдозаголовок IPv4 или IPv6 (по семейству адресов) для контрольных сумм TCP, UDP и ICMPv6. */
    public static function pseudoHeader(string $src, string $dst, int $protocol, int $length): string
    {
        if (Ip6::is($src)) {
            return inet_pton($src) . inet_pton($dst) . pack('NCCCC', $length, 0, 0, 0, $protocol);
        }

        return inet_pton($src) . inet_pton($dst) . pack('CCn', 0, $protocol, $length);
    }
}
