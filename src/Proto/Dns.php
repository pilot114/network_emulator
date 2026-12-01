<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * Сообщение DNS (RFC 1035) с одним вопросом и разделами ответа, полномочий и дополнительным.
 * Записи: A, AAAA и NS — этого хватает для иерархии: корень отсылает к домену первого уровня
 * (NS и glue-адрес сервера), тот — к зоне организации, она отвечает адресом.
 *
 * @phpstan-type Record array{name: string, type: int, ttl: int, data: string}
 */
final class Dns
{
    public const NOERROR = 0;
    public const NXDOMAIN = 3;
    public const TYPE_A = 1;
    public const TYPE_NS = 2;
    public const TYPE_AAAA = 28;
    private const CLASS_IN = 1;
    private const QR = 0x8000;
    private const AA = 0x0400;
    private const RD = 0x0100;
    private const RA = 0x0080;
    private const TYPE_NAMES = [1 => 'A', 2 => 'NS', 28 => 'AAAA'];

    /**
     * @param list<Record> $answers
     * @param list<Record> $authority
     * @param list<Record> $additional
     */
    public function __construct(
        public readonly int $id,
        public readonly bool $response,
        public readonly string $name,
        public readonly int $type = self::TYPE_A,
        public readonly int $rcode = self::NOERROR,
        public readonly array $answers = [],
        public readonly array $authority = [],
        public readonly array $additional = [],
        public readonly bool $recursionDesired = true,
        public readonly bool $authoritative = false,
        public readonly bool $recursionAvailable = false,
    ) {
    }

    public function typeName(): string
    {
        return self::TYPE_NAMES[$this->type] ?? (string) $this->type;
    }

    /** Адрес из ответа на вопрос (A или AAAA); null — ответа нет. */
    public function address(): ?string
    {
        foreach ($this->answers as $record) {
            if ($record['type'] === $this->type && $record['type'] !== self::TYPE_NS) {
                return $record['data'];
            }
        }

        return null;
    }

    /** Адрес из ответа, относящийся именно к имени $name; записи о других именах не в счёт. */
    public function addressFor(string $name): ?string
    {
        foreach ($this->answers as $record) {
            if ($record['type'] === $this->type && $record['type'] !== self::TYPE_NS && strcasecmp(rtrim($record['name'], '.'), $name) === 0) {
                return $record['data'];
            }
        }

        return null;
    }

    public function ttl(): int
    {
        return $this->answers[0]['ttl'] ?? 0;
    }

    public function encode(): string
    {
        $flags = ($this->response ? self::QR | $this->rcode : 0) | ($this->recursionDesired ? self::RD : 0)
            | ($this->authoritative ? self::AA : 0) | ($this->recursionAvailable ? self::RA : 0);
        $message = pack('nnnnnn', $this->id, $flags, 1, count($this->answers), count($this->authority), count($this->additional))
            . self::encodeName($this->name) . pack('nn', $this->type, self::CLASS_IN);
        foreach ([...$this->answers, ...$this->authority, ...$this->additional] as $record) {
            $data = $record['type'] === self::TYPE_NS ? self::encodeName($record['data']) : inet_pton($record['data']);
            // имя вопроса — указателем 0xC00C (сжатие имён), остальные — полностью
            $name = strcasecmp($record['name'], $this->name) === 0 ? "\xC0\x0C" : self::encodeName($record['name']);
            $message .= $name . pack('nnNn', $record['type'], self::CLASS_IN, $record['ttl'], strlen($data)) . $data;
        }

        return $message;
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 12) {
            throw new \UnexpectedValueException('DNS: сообщение короче заголовка');
        }
        $h = unpack('nid/nflags/nquestions/nanswers/nauthority/nadditional', $data);
        $offset = 12;
        $name = self::readName($data, $offset);
        if ($offset + 4 > strlen($data)) {
            throw new \UnexpectedValueException('DNS: вопрос обрезан');
        }
        $type = unpack('n', $data, $offset)[1];
        $offset += 4;
        $sections = [];
        foreach (['answers', 'authority', 'additional'] as $section) {
            $sections[$section] = [];
            for ($i = 0; $i < $h[$section]; $i++) {
                $recordName = self::readName($data, $offset);
                if ($offset + 10 > strlen($data)) {
                    throw new \UnexpectedValueException('DNS: запись обрезана');
                }
                $rr = unpack('ntype/nclass/Nttl/nlength', $data, $offset);
                $offset += 10;
                $value = match ($rr['type']) {
                    self::TYPE_A, self::TYPE_AAAA => in_array($rr['length'], [4, 16], true) ? inet_ntop(substr($data, $offset, $rr['length'])) : null,
                    self::TYPE_NS => (static function () use ($data, $offset): string {
                        $at = $offset;

                        return self::readName($data, $at);
                    })(),
                    default => null,
                };
                if ($value !== null) {
                    $sections[$section][] = ['name' => $recordName, 'type' => $rr['type'], 'ttl' => $rr['ttl'], 'data' => $value];
                }
                $offset += $rr['length'];
            }
        }
        $flags = $h['flags'];

        return new self(
            $h['id'], (bool) ($flags & self::QR), $name, $type, $flags & 0x0F,
            $sections['answers'], $sections['authority'], $sections['additional'],
            (bool) ($flags & self::RD), (bool) ($flags & self::AA), (bool) ($flags & self::RA),
        );
    }

    public function describe(): string
    {
        if (!$this->response) {
            return sprintf('DNS запрос #%04x %s? %s%s', $this->id, $this->typeName(), $this->name, $this->recursionDesired ? '' : ' (итеративный)');
        }
        if ($this->rcode === self::NXDOMAIN) {
            return sprintf('DNS ответ #%04x %s NXDOMAIN', $this->id, $this->name);
        }
        $answer = $this->address();
        if ($answer !== null) {
            return sprintf('DNS ответ #%04x %s %s %s, TTL %d%s', $this->id, $this->name, $this->typeName(), $answer, $this->ttl(), $this->authoritative ? ' (авторитетный)' : '');
        }
        $referral = array_values(array_filter($this->authority, static fn(array $r) => $r['type'] === self::TYPE_NS));
        if ($referral !== []) {
            return sprintf('DNS ответ #%04x %s: отсылка к зоне %s, NS %s', $this->id, $this->name, $referral[0]['name'], implode(', ', array_column($referral, 'data')));
        }

        return sprintf('DNS ответ #%04x %s: нет записи %s', $this->id, $this->name, $this->typeName());
    }

    private static function encodeName(string $name): string
    {
        $encoded = '';
        foreach (array_filter(explode('.', rtrim($name, '.')), static fn(string $label) => $label !== '') as $label) {
            $encoded .= chr(strlen($label)) . $label;
        }

        return $encoded . "\0";
    }

    /** Читает имя (с поддержкой указателей) и сдвигает $offset за его конец. */
    private static function readName(string $data, int &$offset): string
    {
        $labels = [];
        $position = $offset;
        $jumps = 0;
        while (true) {
            if ($position >= strlen($data)) {
                throw new \UnexpectedValueException('DNS: имя выходит за пределы сообщения');
            }
            $length = ord($data[$position]);
            if ($length === 0) {
                if ($jumps === 0) {
                    $offset = $position + 1;
                }

                return implode('.', $labels);
            }
            if (($length & 0xC0) === 0xC0) {
                if ($position + 1 >= strlen($data) || ++$jumps > 16) {
                    throw new \UnexpectedValueException('DNS: некорректный указатель на имя');
                }
                if ($jumps === 1) {
                    $offset = $position + 2;
                }
                $position = (($length & 0x3F) << 8) | ord($data[$position + 1]);
                continue;
            }
            $labels[] = substr($data, $position + 1, $length);
            $position += $length + 1;
        }
    }
}
