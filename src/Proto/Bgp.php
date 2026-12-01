<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * Сообщения BGP-4 (RFC 4271) с двухбайтовыми номерами AS: OPEN, UPDATE, NOTIFICATION, KEEPALIVE.
 * UPDATE несёт ORIGIN, AS_PATH (AS_SEQUENCE), NEXT_HOP и для iBGP — LOCAL_PREF.
 *
 * @phpstan-type Path array{asPath: list<int>, nextHop: string, localPref: ?int}
 */
final class Bgp
{
    public const PORT = 179;
    public const OPEN = 1;
    public const UPDATE = 2;
    public const NOTIFICATION = 3;
    public const KEEPALIVE = 4;
    public const HOLD_EXPIRED = 4;
    public const CEASE = 6;
    private const HEADER = 19;
    private const ATTR_ORIGIN = 1;
    private const ATTR_AS_PATH = 2;
    private const ATTR_NEXT_HOP = 3;
    private const ATTR_LOCAL_PREF = 5;
    private const AS_SEQUENCE = 2;
    private const NAMES = [1 => 'OPEN', 2 => 'UPDATE', 3 => 'NOTIFICATION', 4 => 'KEEPALIVE'];

    public static function open(int $asn, int $hold, string $routerId): string
    {
        return self::message(self::OPEN, pack('Cnn', 4, $asn, $hold) . inet_pton($routerId) . "\0");
    }

    public static function keepalive(): string
    {
        return self::message(self::KEEPALIVE, '');
    }

    public static function notification(int $code, int $subcode = 0): string
    {
        return self::message(self::NOTIFICATION, pack('CC', $code, $subcode));
    }

    /**
     * @param list<array{0: int, 1: int}> $withdrawn сеть, префикс
     * @param list<array{0: int, 1: int}> $prefixes объявляемые сети с общими атрибутами $path
     * @param ?Path $path
     */
    public static function update(array $withdrawn, array $prefixes, ?array $path): string
    {
        $attributes = '';
        if ($prefixes !== []) {
            $segment = $path['asPath'] === [] ? '' : pack('CC', self::AS_SEQUENCE, count($path['asPath'])) . pack('n*', ...$path['asPath']);
            $attributes = self::attribute(self::ATTR_ORIGIN, "\0")
                . self::attribute(self::ATTR_AS_PATH, $segment)
                . self::attribute(self::ATTR_NEXT_HOP, inet_pton($path['nextHop']));
            if ($path['localPref'] !== null) {
                $attributes .= self::attribute(self::ATTR_LOCAL_PREF, pack('N', $path['localPref']));
            }
        }
        $withdrawnBytes = implode('', array_map(self::prefix(...), $withdrawn));

        return self::message(
            self::UPDATE,
            pack('n', strlen($withdrawnBytes)) . $withdrawnBytes . pack('n', strlen($attributes)) . $attributes . implode('', array_map(self::prefix(...), $prefixes)),
        );
    }

    /**
     * Выделяет из потока TCP целые сообщения.
     *
     * @return list<array{type: int, body: string}>
     */
    public static function split(string &$buffer): array
    {
        $messages = [];
        while (strlen($buffer) >= self::HEADER) {
            $length = unpack('n', $buffer, 16)[1];
            if ($length < self::HEADER || substr($buffer, 0, 16) !== str_repeat("\xFF", 16)) {
                throw new \UnexpectedValueException('BGP: нарушена синхронизация потока сообщений');
            }
            if (strlen($buffer) < $length) {
                break;
            }
            $messages[] = ['type' => ord($buffer[18]), 'body' => substr($buffer, self::HEADER, $length - self::HEADER)];
            $buffer = substr($buffer, $length);
        }

        return $messages;
    }

    /** @return array{asn: int, hold: int, routerId: string} */
    public static function decodeOpen(string $body): array
    {
        $h = unpack('Cversion/nasn/nhold', $body);

        return ['asn' => $h['asn'], 'hold' => $h['hold'], 'routerId' => inet_ntop(substr($body, 5, 4))];
    }

    /** @return array{withdrawn: list<array{0: int, 1: int}>, prefixes: list<array{0: int, 1: int}>, path: ?Path} */
    public static function decodeUpdate(string $body): array
    {
        $withdrawnLength = unpack('n', $body)[1];
        $withdrawn = self::prefixes(substr($body, 2, $withdrawnLength));
        $attributesLength = unpack('n', $body, 2 + $withdrawnLength)[1];
        $attributes = substr($body, 4 + $withdrawnLength, $attributesLength);
        $prefixes = self::prefixes(substr($body, 4 + $withdrawnLength + $attributesLength));
        $path = ['asPath' => [], 'nextHop' => '0.0.0.0', 'localPref' => null];
        for ($offset = 0; $offset + 3 <= strlen($attributes);) {
            $flags = ord($attributes[$offset]);
            $type = ord($attributes[$offset + 1]);
            $extended = (bool) ($flags & 0x10);
            $length = $extended ? unpack('n', $attributes, $offset + 2)[1] : ord($attributes[$offset + 2]);
            $value = substr($attributes, $offset + ($extended ? 4 : 3), $length);
            $offset += ($extended ? 4 : 3) + $length;
            match ($type) {
                self::ATTR_AS_PATH => $path['asPath'] = strlen($value) >= 2 ? array_values(unpack('n*', substr($value, 2, 2 * ord($value[1]))) ?: []) : [],
                self::ATTR_NEXT_HOP => $path['nextHop'] = inet_ntop($value),
                self::ATTR_LOCAL_PREF => $path['localPref'] = unpack('N', $value)[1],
                default => null,
            };
        }

        return ['withdrawn' => $withdrawn, 'prefixes' => $prefixes, 'path' => $prefixes === [] ? null : $path];
    }

    /** Описание всех сообщений сегмента для ленты кадров; null — в сегменте нет начала сообщения. */
    public static function describe(string $payload): ?string
    {
        if (!str_starts_with($payload, str_repeat("\xFF", 16))) {
            return null;
        }
        $parts = [];
        try {
            foreach (self::split($payload) as $message) {
                $parts[] = match ($message['type']) {
                    self::OPEN => (static function (array $open): string {
                        return "OPEN AS {$open['asn']} hold {$open['hold']} с id {$open['routerId']}";
                    })(self::decodeOpen($message['body'])),
                    self::UPDATE => self::describeUpdate(self::decodeUpdate($message['body'])),
                    self::NOTIFICATION => 'NOTIFICATION ' . match (ord($message['body'][0] ?? "\0")) {
                        self::HOLD_EXPIRED => 'hold timer expired',
                        self::CEASE => 'cease',
                        default => 'код ' . ord($message['body'][0] ?? "\0"),
                    },
                    default => self::NAMES[$message['type']] ?? "тип {$message['type']}",
                };
            }
        } catch (\UnexpectedValueException | \ValueError) {
            return null;
        }

        return implode('; ', $parts) . ($payload !== '' ? ' (продолжение в следующем сегменте)' : '');
    }

    /** @param array{withdrawn: list<array{0: int, 1: int}>, prefixes: list<array{0: int, 1: int}>, path: ?Path} $update */
    private static function describeUpdate(array $update): string
    {
        $format = static fn(array $p) => long2ip($p[0]) . "/{$p[1]}";
        $parts = [];
        if ($update['prefixes'] !== []) {
            $path = $update['path'];
            $parts[] = implode(', ', array_map($format, $update['prefixes']))
                . ' AS_PATH ' . ($path['asPath'] === [] ? '(пусто)' : implode(' ', $path['asPath']))
                . " NEXT_HOP {$path['nextHop']}" . ($path['localPref'] !== null ? " LOCAL_PREF {$path['localPref']}" : '');
        }
        if ($update['withdrawn'] !== []) {
            $parts[] = 'отозваны ' . implode(', ', array_map($format, $update['withdrawn']));
        }

        return 'UPDATE ' . ($parts === [] ? '(конец таблицы)' : implode('; ', $parts));
    }

    private static function message(int $type, string $body): string
    {
        return str_repeat("\xFF", 16) . pack('nC', self::HEADER + strlen($body), $type) . $body;
    }

    private static function attribute(int $type, string $value): string
    {
        return pack('CCC', 0x40, $type, strlen($value)) . $value;
    }

    /** @param array{0: int, 1: int} $prefix */
    private static function prefix(array $prefix): string
    {
        return chr($prefix[1]) . substr(pack('N', $prefix[0]), 0, intdiv($prefix[1] + 7, 8));
    }

    /** @return list<array{0: int, 1: int}> */
    private static function prefixes(string $data): array
    {
        $prefixes = [];
        for ($offset = 0; $offset < strlen($data);) {
            $length = ord($data[$offset]);
            $bytes = intdiv($length + 7, 8);
            $prefixes[] = [unpack('N', str_pad(substr($data, $offset + 1, $bytes), 4, "\0"))[1], $length];
            $offset += 1 + $bytes;
        }

        return $prefixes;
    }
}
