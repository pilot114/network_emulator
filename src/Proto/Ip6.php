<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** Арифметика IPv6-адресов (адреса — строки в сокращённой записи, как у inet_ntop). */
final class Ip6
{
    public const ALL_NODES = 'ff02::1';
    public const ALL_ROUTERS = 'ff02::2';
    public const UNSPECIFIED = '::';

    public static function isValid(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    }

    /** Адрес IPv6 (по двоеточию) — так различаются семейства во всём стеке. */
    public static function is(string $ip): bool
    {
        return str_contains($ip, ':');
    }

    /** Приводит к канонической сокращённой записи. */
    public static function normalize(string $ip): string
    {
        return inet_ntop(inet_pton($ip));
    }

    /** Сеть адреса: первые $prefix бит, остальные — нули (16 байт). */
    public static function network(string $ip, int $prefix): string
    {
        $binary = inet_pton($ip);
        $full = intdiv($prefix, 8);
        $result = substr($binary, 0, $full);
        if ($prefix % 8 !== 0) {
            $result .= chr(ord($binary[$full]) & (0xFF << (8 - $prefix % 8)) & 0xFF);
        }

        return str_pad($result, 16, "\0");
    }

    public static function inSubnet(string $ip, string $network, int $prefix): bool
    {
        return self::network($ip, $prefix) === $network;
    }

    public static function isMulticast(string $ip): bool
    {
        return str_starts_with(inet_pton($ip), "\xFF");
    }

    public static function isLinkLocal(string $ip): bool
    {
        return self::inSubnet($ip, self::network('fe80::', 10), 10);
    }

    /** Идентификатор интерфейса EUI-64 из MAC: ff:fe в середине, инвертирован бит U/L. */
    public static function eui64(string $prefix, string $mac): string
    {
        $id = (chr(ord($mac[0]) ^ 0x02)) . substr($mac, 1, 2) . "\xFF\xFE" . substr($mac, 3, 3);

        return inet_ntop(substr(self::network($prefix, 64), 0, 8) . $id);
    }

    /** Группа запрошенного узла ff02::1:ffXX:XXXX — по ней NDP ищет соседа. */
    public static function solicitedNode(string $ip): string
    {
        return inet_ntop("\xFF\x02" . str_repeat("\0", 9) . "\x01\xFF" . substr(inet_pton($ip), 13, 3));
    }

    /** Групповой MAC 33:33 и младшие 32 бита адреса группы (RFC 2464). */
    public static function multicastMac(string $group): string
    {
        return "\x33\x33" . substr(inet_pton($group), 12, 4);
    }
}
