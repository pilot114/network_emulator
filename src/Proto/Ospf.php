<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * Пакеты OSPFv2 (RFC 2328), область 0, без аутентификации: Hello, Database Description,
 * Link State Request, Link State Update, Link State Acknowledgment. LSA — только Router-LSA (тип 1).
 *
 * @phpstan-type Lsa array{age: int, adv: string, seq: int, links: list<array{id: string, data: string, type: int, metric: int}>}
 */
final class Ospf
{
    public const PROTOCOL = 89;
    public const ALL_ROUTERS = '224.0.0.5';
    public const HELLO = 1;
    public const DD = 2;
    public const LSR = 3;
    public const LSU = 4;
    public const LSACK = 5;
    public const LINK_P2P = 1;
    public const LINK_STUB = 3;
    public const DD_INIT = 0x04;
    public const DD_MORE = 0x02;
    public const DD_MASTER = 0x01;
    private const OPTIONS = 0x02; // E: внешние маршруты допускаются
    private const ROUTER_LSA = 1;
    private const NAMES = [1 => 'Hello', 2 => 'DB Description', 3 => 'LS Request', 4 => 'LS Update', 5 => 'LS Ack'];

    /** @param array<string, mixed> $body поля пакета своего типа */
    public function __construct(
        public readonly int $type,
        public readonly string $routerId,
        public readonly array $body,
    ) {
    }

    /**
     * @param list<string> $neighbors
     */
    public static function hello(string $routerId, int $prefix, int $interval, int $dead, array $neighbors): self
    {
        return new self(self::HELLO, $routerId, ['mask' => $prefix, 'interval' => $interval, 'dead' => $dead, 'neighbors' => $neighbors]);
    }

    public function encode(): string
    {
        $b = $this->body;
        $body = match ($this->type) {
            self::HELLO => pack('NnCCNNN', Ip::mask($b['mask']), $b['interval'], self::OPTIONS, 1, $b['dead'], 0, 0)
                . implode('', array_map(inet_pton(...), $b['neighbors'])),
            self::DD => pack('nCCN', 1500, self::OPTIONS, $b['flags'], $b['seq']) . implode('', array_map(self::lsaHeader(...), $b['lsas'])),
            self::LSR => implode('', array_map(static fn(string $adv) => pack('N', self::ROUTER_LSA) . inet_pton($adv) . inet_pton($adv), $b['requests'])),
            self::LSU => pack('N', count($b['lsas'])) . implode('', array_map(self::encodeLsa(...), $b['lsas'])),
            self::LSACK => implode('', array_map(self::lsaHeader(...), $b['lsas'])),
        };
        $packet = pack('CCn', 2, $this->type, 24 + strlen($body)) . inet_pton($this->routerId) . pack('NnnJ', 0, 0, 0, 0) . $body;

        return substr_replace($packet, pack('n', Checksum::compute($packet)), 12, 2);
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 24 || ord($data[0]) !== 2) {
            throw new \UnexpectedValueException('OSPF: некорректный заголовок');
        }
        $type = ord($data[1]);
        $length = min(unpack('n', $data, 2)[1], strlen($data));
        $routerId = inet_ntop(substr($data, 4, 4));
        $body = substr($data, 24, $length - 24);
        $fields = match ($type) {
            self::HELLO => [
                'mask' => 32 - (int) log(((~unpack('N', $body)[1]) & 0xFFFFFFFF) + 1, 2),
                'interval' => unpack('n', $body, 4)[1],
                'dead' => unpack('N', $body, 8)[1],
                'neighbors' => array_map(inet_ntop(...), str_split(substr($body, 20), 4) ?: []),
            ],
            self::DD => ['flags' => ord($body[3]), 'seq' => unpack('N', $body, 4)[1], 'lsas' => self::headers(substr($body, 8))],
            self::LSR => ['requests' => array_map(static fn(string $entry) => inet_ntop(substr($entry, 8, 4)), array_filter(str_split($body, 12), static fn($e) => strlen($e) === 12))],
            self::LSU => ['lsas' => self::decodeLsas($body)],
            self::LSACK => ['lsas' => self::headers($body)],
            default => throw new \UnexpectedValueException("OSPF: неизвестный тип пакета $type"),
        };
        $fields = array_map(static fn($value) => is_array($value) ? array_values($value) : $value, $fields);

        return new self($type, $routerId, $fields);
    }

    public function describe(): string
    {
        $b = $this->body;
        $lsas = static fn(array $list) => implode(', ', array_map(static fn(array $lsa) => "{$lsa['adv']}#" . sprintf('%x', $lsa['seq']), $list));
        $details = match ($this->type) {
            self::HELLO => 'соседи: ' . ($b['neighbors'] === [] ? 'нет' : implode(', ', $b['neighbors'])),
            self::DD => sprintf('seq=%d%s%s%s', $b['seq'], $b['flags'] & self::DD_INIT ? ' I' : '', $b['flags'] & self::DD_MORE ? ' M' : '', $b['flags'] & self::DD_MASTER ? ' MS' : '')
                . ($b['lsas'] === [] ? '' : ' LSA: ' . $lsas($b['lsas'])),
            self::LSR => 'запрос LSA: ' . implode(', ', $b['requests']),
            self::LSU => 'Router-LSA: ' . implode('; ', array_map(
                static fn(array $lsa) => sprintf('%s#%x (%d связей)', $lsa['adv'], $lsa['seq'], count($lsa['links'])),
                $b['lsas'],
            )),
            self::LSACK => 'подтверждены: ' . $lsas($b['lsas']),
        };

        return "OSPF {$this->name()} от {$this->routerId}  $details";
    }

    public function name(): string
    {
        return self::NAMES[$this->type];
    }

    /** @param Lsa $lsa */
    public static function encodeLsa(array $lsa): string
    {
        $body = pack('CCn', 0, 0, count($lsa['links']));
        foreach ($lsa['links'] as $link) {
            $body .= inet_pton($link['id']) . inet_pton($link['data']) . pack('CCn', $link['type'], 0, $link['metric']);
        }
        $encoded = pack('nCC', $lsa['age'], self::OPTIONS, self::ROUTER_LSA) . inet_pton($lsa['adv']) . inet_pton($lsa['adv'])
            . pack('Nnn', $lsa['seq'], 0, 20 + strlen($body)) . $body;

        return substr_replace($encoded, pack('n', self::fletcher(substr($encoded, 2), 14)), 16, 2);
    }

    /** @param Lsa $lsa */
    private static function lsaHeader(array $lsa): string
    {
        return substr(self::encodeLsa($lsa), 0, 20);
    }

    /** @return list<array{age: int, adv: string, seq: int}> */
    private static function headers(string $data): array
    {
        $headers = [];
        foreach (str_split($data, 20) as $header) {
            if (strlen($header) === 20) {
                $headers[] = ['age' => unpack('n', $header)[1], 'adv' => inet_ntop(substr($header, 8, 4)), 'seq' => unpack('N', $header, 12)[1]];
            }
        }

        return $headers;
    }

    /** @return list<Lsa> */
    private static function decodeLsas(string $body): array
    {
        $count = unpack('N', $body)[1];
        $offset = 4;
        $lsas = [];
        for ($i = 0; $i < $count && $offset + 24 <= strlen($body); $i++) {
            $length = unpack('n', $body, $offset + 18)[1];
            $links = [];
            $linkCount = unpack('n', $body, $offset + 22)[1];
            for ($j = 0, $p = $offset + 24; $j < $linkCount && $p + 12 <= strlen($body); $j++, $p += 12) {
                $links[] = [
                    'id' => inet_ntop(substr($body, $p, 4)),
                    'data' => inet_ntop(substr($body, $p + 4, 4)),
                    'type' => ord($body[$p + 8]),
                    'metric' => unpack('n', $body, $p + 10)[1],
                ];
            }
            $lsas[] = ['age' => unpack('n', $body, $offset)[1], 'adv' => inet_ntop(substr($body, $offset + 8, 4)), 'seq' => unpack('N', $body, $offset + 12)[1], 'links' => $links];
            $offset += max($length, 24);
        }

        return $lsas;
    }

    /** Контрольная сумма Флетчера (ISO 8473, приложение C) для LSA без поля LS age. */
    private static function fletcher(string $data, int $offset): int
    {
        $data = substr_replace($data, "\0\0", $offset, 2);
        $c0 = $c1 = 0;
        foreach (unpack('C*', $data) as $byte) {
            $c0 = ($c0 + $byte) % 255;
            $c1 = ($c1 + $c0) % 255;
        }
        $x = ((strlen($data) - $offset - 1) * $c0 - $c1) % 255;
        if ($x <= 0) {
            $x += 255;
        }
        $y = 510 - $c0 - $x;
        if ($y > 255) {
            $y -= 255;
        }

        return ($x << 8) | ($y & 0xFF);
    }
}
