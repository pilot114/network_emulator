<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

use Oleg\NetworkEmulator\Tls\Tls13;

/**
 * Пакеты и кадры QUIC v1 (RFC 9000, 9001): длинный заголовок (Initial, Handshake), короткий (1-RTT),
 * защита пакета AES-128-GCM и защита заголовка маской AES-ECB. Номера пакетов кодируются 2 байтами.
 */
final class Quic
{
    public const VERSION = 1;
    public const INITIAL_SALT = "\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a";
    public const PADDING = 0x00;
    public const PING = 0x01;
    public const ACK = 0x02;
    public const CRYPTO = 0x06;
    public const STREAM = 0x08;
    public const MAX_DATA = 0x10;
    public const MAX_STREAM_DATA = 0x11;
    public const CONNECTION_CLOSE = 0x1c;
    public const HANDSHAKE_DONE = 0x1e;
    private const TYPES = ['initial' => 0, 'handshake' => 2];

    /** @return array{key: string, iv: string, hp: string} */
    public static function keys(string $secret): array
    {
        return [
            'key' => Tls13::expandLabel($secret, 'quic key', '', 16),
            'iv' => Tls13::expandLabel($secret, 'quic iv', '', 12),
            'hp' => Tls13::expandLabel($secret, 'quic hp', '', 16),
        ];
    }

    /** @return array{client: string, server: string} секреты Initial из Destination Connection ID клиента */
    public static function initialSecrets(string $dcid): array
    {
        $initial = Tls13::extract(self::INITIAL_SALT, $dcid);

        return ['client' => Tls13::expandLabel($initial, 'client in', '', 32), 'server' => Tls13::expandLabel($initial, 'server in', '', 32)];
    }

    /**
     * Защищённый пакет: заголовок, зашифрованные кадры, маска на первый байт и номер пакета.
     *
     * @param array{key: string, iv: string, hp: string} $keys
     */
    public static function seal(string $level, string $dcid, string $scid, int $number, string $frames, array $keys, int $minimumLength = 0): string
    {
        $pn = pack('n', $number & 0xFFFF);
        if ($level === 'application') {
            $header = chr(0x40 | 0x01) . $dcid; // короткий заголовок, номер — 2 байта
        } else {
            $length = strlen($pn) + strlen($frames) + 16;
            if ($minimumLength > 0) {
                $base = 1 + 4 + 1 + strlen($dcid) + 1 + strlen($scid) + ($level === 'initial' ? 1 : 0) + 2;
                $padding = max(0, $minimumLength - $base - $length);
                $frames .= str_repeat("\0", $padding); // кадры PADDING до 1200 байт
                $length += $padding;
            }
            $header = chr(0xC0 | (self::TYPES[$level] << 4) | 0x01) . pack('N', self::VERSION)
                . chr(strlen($dcid)) . $dcid . chr(strlen($scid)) . $scid
                . ($level === 'initial' ? "\0" : '') . pack('n', 0x4000 | $length);
        }
        $header .= $pn;
        $payload = Tls13::seal($keys['key'], $keys['iv'], $number, $header, $frames);
        $packet = $header . $payload;
        // маска заголовка — по образцу шифротекста через 4 байта после начала номера пакета
        $pnOffset = strlen($header) - 2;
        $mask = openssl_encrypt(substr($packet, $pnOffset + 4, 16), 'aes-128-ecb', $keys['hp'], OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING);
        $packet[0] = chr(ord($packet[0]) ^ (ord($mask[0]) & ($level === 'application' ? 0x1F : 0x0F)));
        $packet[$pnOffset] = chr(ord($packet[$pnOffset]) ^ ord($mask[1]));
        $packet[$pnOffset + 1] = chr(ord($packet[$pnOffset + 1]) ^ ord($mask[2]));

        return $packet;
    }

    /**
     * Заголовок пакета без снятия защиты: уровень, идентификаторы, где начинается номер и где кончается пакет.
     *
     * @return ?array{level: string, dcid: string, scid: string, pnOffset: int, end: int}
     */
    public static function header(string $datagram, int $offset, int $shortDcidLength): ?array
    {
        $first = ord($datagram[$offset] ?? "\0");
        if (($first & 0x80) === 0) {
            return [
                'level' => 'application', 'dcid' => substr($datagram, $offset + 1, $shortDcidLength), 'scid' => '',
                'pnOffset' => $offset + 1 + $shortDcidLength, 'end' => strlen($datagram),
            ];
        }
        $type = ($first >> 4) & 0x03;
        $level = array_search($type, self::TYPES, true);
        if ($level === false) {
            return null;
        }
        $p = $offset + 5;
        $dcid = substr($datagram, $p + 1, ord($datagram[$p]));
        $p += 1 + strlen($dcid);
        $scid = substr($datagram, $p + 1, ord($datagram[$p]));
        $p += 1 + strlen($scid);
        if ($level === 'initial') {
            $p += 1 + self::varintAt($datagram, $p)[0]; // токен (у нас пустой)
        }
        [$length, $size] = self::varintAt($datagram, $p);

        return ['level' => $level, 'dcid' => $dcid, 'scid' => $scid, 'pnOffset' => $p + $size, 'end' => $p + $size + $length];
    }

    /**
     * Снимает защиту: номер пакета и открытые кадры; null — пакет не расшифровался.
     *
     * @param array{key: string, iv: string, hp: string} $keys
     * @param array{level: string, pnOffset: int, end: int} $header
     * @return ?array{number: int, frames: string}
     */
    public static function open(string $datagram, int $offset, array $header, array $keys, int $expected): ?array
    {
        $packet = substr($datagram, $offset, $header['end'] - $offset);
        $pnOffset = $header['pnOffset'] - $offset;
        if (strlen($packet) < $pnOffset + 4 + 16) {
            return null;
        }
        $mask = openssl_encrypt(substr($packet, $pnOffset + 4, 16), 'aes-128-ecb', $keys['hp'], OPENSSL_RAW_DATA | OPENSSL_ZERO_PADDING);
        $packet[0] = chr(ord($packet[0]) ^ (ord($mask[0]) & ($header['level'] === 'application' ? 0x1F : 0x0F)));
        $pnLength = (ord($packet[0]) & 0x03) + 1;
        for ($i = 0; $i < $pnLength; $i++) {
            $packet[$pnOffset + $i] = chr(ord($packet[$pnOffset + $i]) ^ ord($mask[1 + $i]));
        }
        $truncated = (int) hexdec(bin2hex(substr($packet, $pnOffset, $pnLength)));
        // полный номер — ближайший к ожидаемому с теми же младшими битами (RFC 9000, приложение A)
        $window = 1 << (8 * $pnLength);
        $number = ($expected & ~($window - 1)) | $truncated;
        if ($number <= $expected - $window / 2) {
            $number += $window;
        } elseif ($number > $expected + $window / 2 && $number >= $window) {
            $number -= $window;
        }
        $headerBytes = substr($packet, 0, $pnOffset + $pnLength);
        $frames = Tls13::open($keys['key'], $keys['iv'], $number, $headerBytes, substr($packet, $pnOffset + $pnLength));

        return $frames === null ? null : ['number' => $number, 'frames' => $frames];
    }

    public static function varint(int $value): string
    {
        return match (true) {
            $value < 0x40 => chr($value),
            $value < 0x4000 => pack('n', 0x4000 | $value),
            $value < 0x40000000 => pack('N', 0x80000000 | $value),
            default => pack('J', (0xC0 << 56) | $value),
        };
    }

    /** @return array{0: int, 1: int} значение и длина в байтах */
    public static function varintAt(string $data, int $offset): array
    {
        $first = ord($data[$offset] ?? "\0");
        $size = 1 << ($first >> 6);
        $value = $first & 0x3F;
        for ($i = 1; $i < $size; $i++) {
            $value = ($value << 8) | ord($data[$offset + $i] ?? "\0");
        }

        return [$value, $size];
    }

    public static function crypto(int $offset, string $data): string
    {
        return chr(self::CRYPTO) . self::varint($offset) . self::varint(strlen($data)) . $data;
    }

    /** Кадр STREAM со смещением и длиной (биты OFF и LEN), FIN — последний. */
    public static function stream(int $id, int $offset, string $data, bool $fin): string
    {
        return chr(self::STREAM | 0x04 | 0x02 | ($fin ? 0x01 : 0)) . self::varint($id) . self::varint($offset) . self::varint(strlen($data)) . $data;
    }

    /**
     * Кадр ACK по множеству полученных номеров.
     *
     * @param list<int> $received номера по возрастанию
     */
    public static function ack(array $received, int $delay = 0): string
    {
        $ranges = [];
        foreach (array_reverse($received) as $number) {
            $last = array_key_last($ranges);
            if ($last !== null && $ranges[$last][0] === $number + 1) {
                $ranges[$last][0] = $number;
            } else {
                $ranges[] = [$number, $number];
            }
        }
        $ranges = array_slice($ranges, 0, 32);
        $frame = chr(self::ACK) . self::varint($ranges[0][1]) . self::varint($delay) . self::varint(count($ranges) - 1) . self::varint($ranges[0][1] - $ranges[0][0]);
        for ($i = 1; $i < count($ranges); $i++) {
            $frame .= self::varint($ranges[$i - 1][0] - $ranges[$i][1] - 2) . self::varint($ranges[$i][1] - $ranges[$i][0]);
        }

        return $frame;
    }

    /**
     * Разбор кадров пакета.
     *
     * @return list<array<string, mixed>>
     */
    public static function frames(string $data): array
    {
        $frames = [];
        for ($p = 0; $p < strlen($data);) {
            [$type, $size] = self::varintAt($data, $p);
            $p += $size;
            if ($type === self::PADDING) {
                continue;
            }
            if ($type === self::PING || $type === self::HANDSHAKE_DONE) {
                $frames[] = ['type' => $type];
                continue;
            }
            if ($type === self::ACK || $type === 0x03) {
                [$largest, $n] = self::varintAt($data, $p);
                $p += $n;
                [, $n] = self::varintAt($data, $p);
                $p += $n;
                [$count, $n] = self::varintAt($data, $p);
                $p += $n;
                [$first, $n] = self::varintAt($data, $p);
                $p += $n;
                $acked = [[$largest - $first, $largest]];
                $low = $largest - $first;
                for ($i = 0; $i < $count; $i++) {
                    [$gap, $n] = self::varintAt($data, $p);
                    $p += $n;
                    [$length, $n] = self::varintAt($data, $p);
                    $p += $n;
                    $high = $low - $gap - 2;
                    $acked[] = [$high - $length, $high];
                    $low = $high - $length;
                }
                if ($type === 0x03) {
                    for ($i = 0; $i < 3; $i++) {
                        $p += self::varintAt($data, $p)[1];
                    }
                }
                $frames[] = ['type' => self::ACK, 'largest' => $largest, 'ranges' => $acked];
                continue;
            }
            if ($type === self::CRYPTO) {
                [$offset, $n] = self::varintAt($data, $p);
                $p += $n;
                [$length, $n] = self::varintAt($data, $p);
                $p += $n;
                $frames[] = ['type' => self::CRYPTO, 'offset' => $offset, 'data' => substr($data, $p, $length)];
                $p += $length;
                continue;
            }
            if ($type >= self::STREAM && $type <= 0x0f) {
                [$id, $n] = self::varintAt($data, $p);
                $p += $n;
                $offset = 0;
                if ($type & 0x04) {
                    [$offset, $n] = self::varintAt($data, $p);
                    $p += $n;
                }
                $length = strlen($data) - $p;
                if ($type & 0x02) {
                    [$length, $n] = self::varintAt($data, $p);
                    $p += $n;
                }
                $frames[] = ['type' => self::STREAM, 'id' => $id, 'offset' => $offset, 'data' => substr($data, $p, $length), 'fin' => (bool) ($type & 0x01)];
                $p += $length;
                continue;
            }
            if ($type === self::MAX_DATA || $type === 0x12 || $type === 0x13) {
                [$value, $n] = self::varintAt($data, $p);
                $p += $n;
                $frames[] = ['type' => $type, 'value' => $value];
                continue;
            }
            if ($type === self::MAX_STREAM_DATA) {
                [$id, $n] = self::varintAt($data, $p);
                $p += $n;
                [$value, $n] = self::varintAt($data, $p);
                $p += $n;
                $frames[] = ['type' => $type, 'id' => $id, 'value' => $value];
                continue;
            }
            if ($type === self::CONNECTION_CLOSE || $type === 0x1d) {
                [$code, $n] = self::varintAt($data, $p);
                $p += $n;
                if ($type === self::CONNECTION_CLOSE) {
                    $p += self::varintAt($data, $p)[1];
                }
                [$length, $n] = self::varintAt($data, $p);
                $p += $n + $length;
                $frames[] = ['type' => self::CONNECTION_CLOSE, 'code' => $code];
                continue;
            }
            break; // неизвестный кадр: остальное не разбираем
        }

        return $frames;
    }

    /** Транспортные параметры (RFC 9000 §18) — окна потоков и соединения, идентификатор. */
    public static function transportParameters(string $scid, bool $server, ?string $originalDcid): string
    {
        $parameter = static fn(int $id, string $value) => self::varint($id) . self::varint(strlen($value)) . $value;
        $parameters = $parameter(0x04, self::varint(16 * 1024 * 1024))   // initial_max_data
            . $parameter(0x05, self::varint(4 * 1024 * 1024))            // initial_max_stream_data_bidi_local
            . $parameter(0x06, self::varint(4 * 1024 * 1024))            // initial_max_stream_data_bidi_remote
            . $parameter(0x07, self::varint(1024 * 1024))                // initial_max_stream_data_uni
            . $parameter(0x08, self::varint(100))                        // initial_max_streams_bidi
            . $parameter(0x09, self::varint(100))                        // initial_max_streams_uni
            . $parameter(0x01, self::varint(30_000))                     // max_idle_timeout, мс
            . $parameter(0x0f, $scid);                                   // initial_source_connection_id
        if ($server && $originalDcid !== null) {
            $parameters .= $parameter(0x00, $originalDcid);               // original_destination_connection_id
        }

        return $parameters;
    }
}
