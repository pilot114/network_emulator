<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** Арифметика IPv4-адресов и подсетей (адреса — строки в точечной записи). */
final class Ip
{
    public const BROADCAST = '255.255.255.255';

    public static function isValid(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    }

    public static function mask(int $prefix): int
    {
        return $prefix === 0 ? 0 : (0xFFFFFFFF << (32 - $prefix)) & 0xFFFFFFFF;
    }

    public static function network(string $ip, int $prefix): int
    {
        return ip2long($ip) & self::mask($prefix);
    }

    /** 224.0.0.0/4 */
    public static function isMulticast(string $ip): bool
    {
        return (ip2long($ip) >> 28) === 0xE;
    }

    public static function inSubnet(string $ip, int $network, int $prefix): bool
    {
        return self::network($ip, $prefix) === $network;
    }
}
