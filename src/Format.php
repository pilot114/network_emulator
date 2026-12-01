<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

/** Человекочитаемые объёмы и скорости для сообщений приложений. */
final class Format
{
    public static function bytes(int $bytes): string
    {
        return match (true) {
            $bytes >= 1_000_000 => sprintf('%.1f МБ', $bytes / 1_000_000),
            $bytes >= 1_000 => sprintf('%.1f КБ', $bytes / 1_000),
            default => "$bytes байт",
        };
    }

    /** Скорость передачи $bytes за $seconds; для мгновенной (loopback) передачи скорость не определена. */
    public static function rate(int $bytes, float $seconds): string
    {
        return $seconds > 0 ? sprintf('%.2f Мбит/с', $bytes * 8 / $seconds / 1e6) : 'loopback';
    }

    /** Пропускная способность канала: 1 Гбит/с, 100 Мбит/с, 512 кбит/с. */
    public static function bandwidth(float $bps): string
    {
        return match (true) {
            $bps >= 1e9 => round($bps / 1e9, 3) . ' Гбит/с',
            $bps >= 1e6 => round($bps / 1e6, 3) . ' Мбит/с',
            default => round($bps / 1e3, 3) . ' кбит/с',
        };
    }

    /** Время в миллисекундах для сообщений: до наносекунд, без хвостовых нулей. */
    public static function ms(float $seconds): string
    {
        return rtrim(rtrim(sprintf('%.6f', $seconds * 1000), '0'), '.');
    }
}
