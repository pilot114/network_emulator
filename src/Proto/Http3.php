<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * Кадры HTTP/3 (RFC 9114) и поля QPACK (RFC 9204) только со статической таблицей:
 * поле целиком — индексом, остальное — литералом со ссылкой на имя. Динамической таблицы нет,
 * поэтому потоки кодировщика и декодировщика QPACK не нужны.
 */
final class Http3
{
    public const DATA = 0x00;
    public const HEADERS = 0x01;
    public const SETTINGS = 0x04;
    public const CONTROL_STREAM = 0x00;
    /** Поля статической таблицы QPACK целиком. */
    private const STATIC_FIELDS = [':path /' => 1, ':method GET' => 17, ':scheme https' => 23, ':status 200' => 25, ':status 404' => 27];
    /** Имена статической таблицы для литералов. */
    private const STATIC_NAMES = [':authority' => 0, ':path' => 1, 'content-length' => 4, ':status' => 24, 'content-type' => 44, 'server' => 92];
    private const DECODE = [0 => ':authority', 1 => ':path', 4 => 'content-length', 17 => ':method', 23 => ':scheme', 24 => ':status', 25 => ':status', 27 => ':status', 44 => 'content-type', 92 => 'server'];
    private const VALUES = [1 => '/', 17 => 'GET', 23 => 'https', 25 => '200', 27 => '404'];

    public static function frame(int $type, string $payload): string
    {
        return Quic::varint($type) . Quic::varint(strlen($payload)) . $payload;
    }

    /** Управляющий поток: тип потока и SETTINGS (пустые — значения по умолчанию). */
    public static function controlStream(): string
    {
        return Quic::varint(self::CONTROL_STREAM) . self::frame(self::SETTINGS, '');
    }

    /** @param list<array{0: string, 1: string}> $fields */
    public static function headers(array $fields): string
    {
        $block = "\x00\x00"; // Required Insert Count = 0, Base = 0
        foreach ($fields as [$name, $value]) {
            if (isset(self::STATIC_FIELDS["$name $value"])) {
                $block .= self::integer(self::STATIC_FIELDS["$name $value"], 6, 0xC0); // индекс статической таблицы
            } else {
                $block .= self::integer(self::STATIC_NAMES[$name], 4, 0x50) . self::integer(strlen($value), 7, 0x00) . $value;
            }
        }

        return self::frame(self::HEADERS, $block);
    }

    /** @return array<string, string> */
    public static function decodeHeaders(string $block): array
    {
        $headers = [];
        for ($offset = 2; $offset < strlen($block);) {
            $byte = ord($block[$offset]);
            if (($byte & 0xC0) === 0xC0) {
                $index = self::readInteger($block, $offset, 6);
                $headers[self::DECODE[$index] ?? "#$index"] = self::VALUES[$index] ?? '';
            } else {
                $index = self::readInteger($block, $offset, 4);
                $length = self::readInteger($block, $offset, 7);
                $headers[self::DECODE[$index] ?? "#$index"] = substr($block, $offset, $length);
                $offset += $length;
            }
        }

        return $headers;
    }

    /**
     * Целые кадры из данных потока.
     *
     * @return list<array{type: int, payload: string}>
     */
    public static function split(string &$buffer): array
    {
        $frames = [];
        while ($buffer !== '') {
            [$type, $a] = Quic::varintAt($buffer, 0);
            if ($a >= strlen($buffer)) {
                break;
            }
            [$length, $b] = Quic::varintAt($buffer, $a);
            if (strlen($buffer) < $a + $b + $length) {
                break;
            }
            $frames[] = ['type' => $type, 'payload' => substr($buffer, $a + $b, $length)];
            $buffer = substr($buffer, $a + $b + $length);
        }

        return $frames;
    }

    private static function integer(int $value, int $prefix, int $mask): string
    {
        $max = (1 << $prefix) - 1;
        if ($value < $max) {
            return chr($mask | $value);
        }
        $bytes = chr($mask | $max);
        for ($value -= $max; $value >= 128; $value >>= 7) {
            $bytes .= chr(($value & 0x7F) | 0x80);
        }

        return $bytes . chr($value);
    }

    private static function readInteger(string $data, int &$offset, int $prefix): int
    {
        $max = (1 << $prefix) - 1;
        $value = ord($data[$offset++]) & $max;
        if ($value < $max) {
            return $value;
        }
        for ($shift = 0; $offset < strlen($data); $shift += 7) {
            $byte = ord($data[$offset++]);
            $value += ($byte & 0x7F) << $shift;
            if (!($byte & 0x80)) {
                break;
            }
        }

        return $value;
    }
}
