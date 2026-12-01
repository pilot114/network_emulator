<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** MAC-адреса хранятся в бинарном виде (6 байт). */
final class Mac
{
    public const BROADCAST = "\xff\xff\xff\xff\xff\xff";
    public const ZERO = "\0\0\0\0\0\0";

    /** Локально администрируемый адрес 02:00:xx:xx:xx:xx по порядковому номеру. */
    public static function local(int $n): string
    {
        return "\x02\x00" . pack('N', $n);
    }

    /** Групповой MAC для IPv4 multicast: 01:00:5e и младшие 23 бита адреса группы (RFC 1112). */
    public static function multicast(string $group): string
    {
        return "\x01\x00\x5e" . substr(pack('N', ip2long($group) & 0x7FFFFF), 1);
    }

    public static function format(string $mac): string
    {
        return implode(':', str_split(bin2hex($mac), 2));
    }
}
