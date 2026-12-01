<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** Сообщение DHCP (RFC 2131, 2132): заголовок BOOTP и опции. */
final class Dhcp
{
    public const SERVER_PORT = 67;
    public const CLIENT_PORT = 68;
    public const DISCOVER = 1;
    public const OFFER = 2;
    public const REQUEST = 3;
    public const DECLINE = 4;
    public const ACK = 5;
    public const NAK = 6;
    private const BOOTREQUEST = 1;
    private const BOOTREPLY = 2;
    private const MAGIC = 0x63825363;
    private const BROADCAST_FLAG = 0x8000;
    private const OPTION_MASK = 1;
    private const OPTION_ROUTER = 3;
    private const OPTION_DNS = 6;
    private const OPTION_HOSTNAME = 12;
    private const OPTION_REQUESTED = 50;
    private const OPTION_LEASE = 51;
    private const OPTION_TYPE = 53;
    private const OPTION_SERVER = 54;
    private const OPTION_PARAMETERS = 55;
    private const NAMES = [1 => 'DISCOVER', 2 => 'OFFER', 3 => 'REQUEST', 4 => 'DECLINE', 5 => 'ACK', 6 => 'NAK'];

    public function __construct(
        public readonly int $type,
        public readonly int $xid,
        public readonly string $mac,
        public readonly string $clientIp = '0.0.0.0',
        public readonly string $yourIp = '0.0.0.0',
        public readonly string $relay = '0.0.0.0',
        public readonly int $hops = 0,
        public readonly ?string $requested = null,
        public readonly ?string $server = null,
        public readonly ?int $prefix = null,
        public readonly ?string $router = null,
        public readonly ?string $dns = null,
        public readonly ?int $lease = null,
        public readonly ?string $hostname = null,
    ) {
    }

    /** Тип сообщения: DISCOVER, OFFER, … */
    public function typeName(): string
    {
        return self::NAMES[$this->type] ?? "тип {$this->type}";
    }

    public function isReply(): bool
    {
        return in_array($this->type, [self::OFFER, self::ACK, self::NAK], true);
    }

    /** Копия с заполненным адресом ретранслятора (giaddr) и счётчиком хопов. */
    public function relayed(string $relay): self
    {
        return new self(
            $this->type, $this->xid, $this->mac, $this->clientIp, $this->yourIp, $this->relay === '0.0.0.0' ? $relay : $this->relay,
            $this->hops + 1, $this->requested, $this->server, $this->prefix, $this->router, $this->dns, $this->lease, $this->hostname,
        );
    }

    public function encode(): string
    {
        $options = pack('CCC', self::OPTION_TYPE, 1, $this->type);
        $add = static function (int $code, ?string $value) use (&$options): void {
            if ($value !== null) {
                $options .= pack('CC', $code, strlen($value)) . $value;
            }
        };
        $add(self::OPTION_REQUESTED, $this->requested === null ? null : inet_pton($this->requested));
        $add(self::OPTION_SERVER, $this->server === null ? null : inet_pton($this->server));
        $add(self::OPTION_LEASE, $this->lease === null ? null : pack('N', $this->lease));
        $add(self::OPTION_MASK, $this->prefix === null ? null : pack('N', Ip::mask($this->prefix)));
        $add(self::OPTION_ROUTER, $this->router === null ? null : inet_pton($this->router));
        $add(self::OPTION_DNS, $this->dns === null ? null : inet_pton($this->dns));
        $add(self::OPTION_HOSTNAME, $this->hostname);
        if (!$this->isReply()) {
            $add(self::OPTION_PARAMETERS, pack('C*', self::OPTION_MASK, self::OPTION_ROUTER, self::OPTION_DNS));
        }

        return pack('CCCCNnn', $this->isReply() ? self::BOOTREPLY : self::BOOTREQUEST, 1, 6, $this->hops, $this->xid, 0, self::BROADCAST_FLAG)
            . inet_pton($this->clientIp) . inet_pton($this->yourIp) . inet_pton('0.0.0.0') . inet_pton($this->relay)
            . str_pad($this->mac, 16, "\0") . str_repeat("\0", 192) . pack('N', self::MAGIC) . $options . "\xFF";
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 240 || unpack('N', $data, 236)[1] !== self::MAGIC) {
            throw new \UnexpectedValueException('DHCP: нет magic cookie');
        }
        $options = [];
        for ($offset = 240; $offset < strlen($data);) {
            $code = ord($data[$offset]);
            if ($code === 255) {
                break;
            }
            if ($code === 0) {
                $offset++;
                continue;
            }
            $length = ord($data[$offset + 1] ?? "\0");
            $options[$code] = substr($data, $offset + 2, $length);
            $offset += 2 + $length;
        }
        $ip = static fn(?string $value) => $value === null || strlen($value) !== 4 ? null : inet_ntop($value);

        return new self(
            ord($options[self::OPTION_TYPE] ?? "\0"),
            unpack('N', $data, 4)[1],
            substr($data, 28, 6),
            inet_ntop(substr($data, 12, 4)),
            inet_ntop(substr($data, 16, 4)),
            inet_ntop(substr($data, 24, 4)),
            ord($data[3]),
            $ip($options[self::OPTION_REQUESTED] ?? null),
            $ip($options[self::OPTION_SERVER] ?? null),
            isset($options[self::OPTION_MASK]) ? 32 - (int) log(((~unpack('N', $options[self::OPTION_MASK])[1]) & 0xFFFFFFFF) + 1, 2) : null,
            $ip(substr($options[self::OPTION_ROUTER] ?? '', 0, 4) ?: null),
            $ip(substr($options[self::OPTION_DNS] ?? '', 0, 4) ?: null),
            isset($options[self::OPTION_LEASE]) ? unpack('N', $options[self::OPTION_LEASE])[1] : null,
            $options[self::OPTION_HOSTNAME] ?? null,
        );
    }

    public function describe(): string
    {
        $text = "DHCP {$this->typeName()}" . sprintf(' xid=%08x %s', $this->xid, Mac::format($this->mac));
        if ($this->yourIp !== '0.0.0.0') {
            $text .= " адрес {$this->yourIp}" . ($this->prefix !== null ? "/{$this->prefix}" : '');
        } elseif ($this->requested !== null) {
            $text .= " просит {$this->requested}";
        }
        if ($this->relay !== '0.0.0.0') {
            $text .= " через ретранслятор {$this->relay}";
        }

        return $text;
    }
}
