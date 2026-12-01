<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * Кадры HTTP/2 (RFC 9113) и заголовки HPACK (RFC 7541) без динамической таблицы и Хаффмана:
 * поля статической таблицы — индексом, остальные — литералом со ссылкой на имя.
 */
final class Http2
{
    public const PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    public const DATA = 0;
    public const HEADERS = 1;
    public const SETTINGS = 4;
    public const PING = 6;
    public const GOAWAY = 7;
    public const WINDOW_UPDATE = 8;
    public const END_STREAM = 0x1;
    public const ACK = 0x1;
    public const END_HEADERS = 0x4;
    public const SETTINGS_INITIAL_WINDOW_SIZE = 4;
    public const MAX_FRAME = 16384;
    /** Поля статической таблицы HPACK, которые используются целиком. */
    private const STATIC_FIELDS = [
        ':method GET' => 2, ':path /' => 4, ':scheme https' => 7, ':status 200' => 8, ':status 404' => 13,
    ];
    /** Имена статической таблицы HPACK для литералов. */
    private const STATIC_NAMES = [':authority' => 1, ':path' => 4, ':status' => 8, 'content-length' => 28, 'content-type' => 31, 'server' => 54];
    private const NAMES = [0 => 'DATA', 1 => 'HEADERS', 4 => 'SETTINGS', 6 => 'PING', 7 => 'GOAWAY', 8 => 'WINDOW_UPDATE'];

    public static function frame(int $type, int $flags, int $stream, string $payload): string
    {
        return substr(pack('N', strlen($payload)), 1) . pack('CCN', $type, $flags, $stream) . $payload;
    }

    /** @param array<int, int> $settings */
    public static function settings(array $settings, bool $ack = false): string
    {
        $payload = '';
        foreach ($settings as $id => $value) {
            $payload .= pack('nN', $id, $value);
        }

        return self::frame(self::SETTINGS, $ack ? self::ACK : 0, 0, $payload);
    }

    public static function windowUpdate(int $stream, int $increment): string
    {
        return self::frame(self::WINDOW_UPDATE, 0, $stream, pack('N', $increment));
    }

    /**
     * Выделяет целые кадры из потока.
     *
     * @return list<array{type: int, flags: int, stream: int, payload: string}>
     */
    public static function split(string &$buffer): array
    {
        $frames = [];
        while (strlen($buffer) >= 9) {
            $length = unpack('N', "\0" . substr($buffer, 0, 3))[1];
            if (strlen($buffer) < 9 + $length) {
                break;
            }
            ['type' => $type, 'flags' => $flags, 'stream' => $stream] = unpack('Ctype/Cflags/Nstream', $buffer, 3);
            $frames[] = ['type' => $type, 'flags' => $flags, 'stream' => $stream & 0x7FFFFFFF, 'payload' => substr($buffer, 9, $length)];
            $buffer = substr($buffer, 9 + $length);
        }

        return $frames;
    }

    /** @param list<array{0: string, 1: string}> $fields */
    public static function encodeHeaders(array $fields): string
    {
        $block = '';
        foreach ($fields as [$name, $value]) {
            if (isset(self::STATIC_FIELDS["$name $value"])) {
                $block .= self::integer(self::STATIC_FIELDS["$name $value"], 7, 0x80); // поле целиком из таблицы
            } elseif (isset(self::STATIC_NAMES[$name])) {
                $block .= self::integer(self::STATIC_NAMES[$name], 4, 0x00) . self::string($value); // литерал без индексации
            } else {
                $block .= "\x00" . self::string($name) . self::string($value);
            }
        }

        return $block;
    }

    /** @return array<string, string> */
    public static function decodeHeaders(string $block): array
    {
        $static = [1 => [':authority', ''], 2 => [':method', 'GET'], 4 => [':path', '/'], 7 => [':scheme', 'https'], 8 => [':status', '200'], 13 => [':status', '404'], 28 => ['content-length', ''], 31 => ['content-type', ''], 54 => ['server', '']];
        $headers = [];
        for ($offset = 0; $offset < strlen($block);) {
            $byte = ord($block[$offset]);
            if ($byte & 0x80) {
                $index = self::readInteger($block, $offset, 7);
                [$name, $value] = $static[$index] ?? ["#$index", ''];
            } else {
                $index = self::readInteger($block, $offset, $byte & 0x40 ? 6 : 4);
                $name = $index === 0 ? self::readString($block, $offset) : ($static[$index][0] ?? "#$index");
                $value = self::readString($block, $offset);
            }
            $headers[$name] = $value;
        }

        return $headers;
    }

    /** Описание кадров в данных одного сегмента для ленты. */
    public static function describe(string $data): string
    {
        $parts = [];
        if (str_starts_with($data, self::PREFACE)) {
            $parts[] = 'преамбула';
            $data = substr($data, strlen(self::PREFACE));
        }
        foreach (self::split($data) as $frame) {
            $text = (self::NAMES[$frame['type']] ?? "тип {$frame['type']}") . ($frame['stream'] > 0 ? " #{$frame['stream']}" : '');
            if ($frame['type'] === self::HEADERS) {
                $headers = self::decodeHeaders($frame['payload']);
                $text .= isset($headers[':status']) ? " {$headers[':status']}" : ' ' . ($headers[':method'] ?? '') . ' ' . ($headers[':path'] ?? '');
            } elseif ($frame['type'] === self::DATA) {
                $text .= ' ' . strlen($frame['payload']) . ' байт' . ($frame['flags'] & self::END_STREAM ? ', конец' : '');
            }
            $parts[] = $text;
        }

        return implode('; ', $parts);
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

    private static function string(string $value): string
    {
        return self::integer(strlen($value), 7, 0x00) . $value;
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

    private static function readString(string $data, int &$offset): string
    {
        $length = self::readInteger($data, $offset, 7);
        $value = substr($data, $offset, $length);
        $offset += $length;

        return $value;
    }
}
