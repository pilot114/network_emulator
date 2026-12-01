<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** Протокол пиров BitTorrent (BEP 3) и кодирование bencode. */
final class BitTorrent
{
    public const CHOKE = 0;
    public const UNCHOKE = 1;
    public const INTERESTED = 2;
    public const NOT_INTERESTED = 3;
    public const HAVE = 4;
    public const BITFIELD = 5;
    public const REQUEST = 6;
    public const PIECE = 7;
    public const CANCEL = 8;
    public const HANDSHAKE_SIZE = 68;
    /** Наибольшее допустимое сообщение: кусок блока до 128 КБ с заголовком. */
    public const MAX_MESSAGE = 9 + 131072;
    private const PROTOCOL = "\x13BitTorrent protocol";
    private const NAMES = ['choke', 'unchoke', 'interested', 'not interested', 'have', 'bitfield', 'request', 'piece', 'cancel'];

    public static function handshake(string $infoHash, string $peerId): string
    {
        return self::PROTOCOL . str_repeat("\0", 8) . $infoHash . $peerId;
    }

    /** @return array{infoHash: string, peerId: string}|null */
    public static function parseHandshake(string $data): ?array
    {
        if (strlen($data) < self::HANDSHAKE_SIZE || !str_starts_with($data, self::PROTOCOL)) {
            return null;
        }

        return ['infoHash' => substr($data, 28, 20), 'peerId' => substr($data, 48, 20)];
    }

    public static function message(int $id, string $payload = ''): string
    {
        return pack('NC', 1 + strlen($payload), $id) . $payload;
    }

    /** Подходит ли длина сообщения его типу (защищает от принятия данных куска за заголовок). */
    public static function validLength(int $id, int $length): bool
    {
        return match ($id) {
            self::CHOKE, self::UNCHOKE, self::INTERESTED, self::NOT_INTERESTED => $length === 1,
            self::HAVE => $length === 5,
            self::REQUEST, self::CANCEL => $length === 13,
            self::BITFIELD => $length > 1 && $length <= 8193,
            self::PIECE => $length > 9 && $length <= self::MAX_MESSAGE,
            default => false,
        };
    }

    /**
     * Описание начала TCP-сегмента: рукопожатие или сообщения, которые с него начинаются.
     * null — сегмент продолжает ранее начатое сообщение (например, данные куска).
     */
    public static function describe(string $segment): ?string
    {
        if (str_starts_with($segment, self::PROTOCOL)) {
            return 'handshake info_hash=' . substr(bin2hex(substr($segment, 28, 20)), 0, 12) . '…';
        }
        $parts = [];
        for ($offset = 0; strlen($segment) - $offset >= 4;) {
            $length = unpack('N', $segment, $offset)[1];
            if ($length === 0) {
                $parts[] = 'keep-alive';
                $offset += 4;
                continue;
            }
            if ($offset + 4 >= strlen($segment) || !self::validLength($id = ord($segment[$offset + 4]), $length)) {
                break;
            }
            $fields = strlen($segment) >= $offset + 13 ? unpack('Nindex/Nbegin', $segment, $offset + 5) : null;
            $parts[] = match ($id) {
                self::HAVE => 'have #' . unpack('N', $segment . "\0\0\0\0", $offset + 5)[1],
                self::REQUEST, self::CANCEL => self::NAMES[$id] . ($fields ? " #{$fields['index']}:{$fields['begin']}" : ''),
                self::PIECE => 'piece' . ($fields ? " #{$fields['index']}:{$fields['begin']}" : '') . ' +' . ($length - 9),
                self::BITFIELD => 'bitfield',
                default => self::NAMES[$id],
            };
            $offset += 4 + $length;
        }

        return $parts === [] ? null : implode(', ', $parts);
    }

    /** @param int|string|array<mixed> $value */
    public static function bencode(int|string|array $value): string
    {
        if (is_int($value)) {
            return "i{$value}e";
        }
        if (is_string($value)) {
            return strlen($value) . ':' . $value;
        }
        if (array_is_list($value)) {
            return 'l' . implode('', array_map(self::bencode(...), $value)) . 'e';
        }
        ksort($value, SORT_STRING);
        $encoded = 'd';
        foreach ($value as $key => $item) {
            $encoded .= self::bencode((string) $key) . self::bencode($item);
        }

        return $encoded . 'e';
    }

    /** @return int|string|array<mixed> */
    public static function bdecode(string $data): int|string|array
    {
        $offset = 0;
        $value = self::decodeAt($data, $offset, 0);
        if ($offset !== strlen($data)) {
            throw new \UnexpectedValueException('bencode: лишние данные в конце');
        }

        return $value;
    }

    /** @return int|string|array<mixed> */
    private static function decodeAt(string $data, int &$offset, int $depth): int|string|array
    {
        if ($depth > 32 || $offset >= strlen($data)) {
            throw new \UnexpectedValueException('bencode: обрезанные или слишком вложенные данные');
        }
        $type = $data[$offset];
        if ($type === 'i') {
            if (!preg_match('/\Gi(-?\d+)e/', $data, $m, 0, $offset)) {
                throw new \UnexpectedValueException('bencode: некорректное число');
            }
            $offset += strlen($m[0]);

            return (int) $m[1];
        }
        if ($type === 'l' || $type === 'd') {
            $offset++;
            $items = [];
            while (($data[$offset] ?? 'e') !== 'e') {
                if ($type === 'l') {
                    $items[] = self::decodeAt($data, $offset, $depth + 1);
                } else {
                    $key = self::decodeAt($data, $offset, $depth + 1);
                    if (!is_string($key)) {
                        throw new \UnexpectedValueException('bencode: ключ словаря должен быть строкой');
                    }
                    $items[$key] = self::decodeAt($data, $offset, $depth + 1);
                }
            }
            $offset++;

            return $items;
        }
        if (!preg_match('/\G(\d+):/', $data, $m, 0, $offset) || $offset + strlen($m[0]) + (int) $m[1] > strlen($data)) {
            throw new \UnexpectedValueException('bencode: некорректная строка');
        }
        $offset += strlen($m[0]);
        $string = substr($data, $offset, (int) $m[1]);
        $offset += (int) $m[1];

        return $string;
    }
}
