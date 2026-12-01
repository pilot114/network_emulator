<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** IGMPv2 (RFC 2236): запрос маршрутизатора, отчёт о членстве хоста, выход из группы. */
final class Igmp
{
    public const PROTOCOL = 2;
    public const QUERY = 0x11;
    public const REPORT = 0x16;
    public const LEAVE = 0x17;
    public const ALL_HOSTS = '224.0.0.1';
    public const ALL_ROUTERS = '224.0.0.2';

    /** @param int $maxResponse наибольшая задержка ответа на запрос, десятые доли секунды */
    public function __construct(public readonly int $type, public readonly string $group = '0.0.0.0', public readonly int $maxResponse = 0)
    {
    }

    public function encode(): string
    {
        $message = pack('CCn', $this->type, $this->maxResponse, 0) . inet_pton($this->group);

        return substr_replace($message, pack('n', Checksum::compute($message)), 2, 2);
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 8) {
            throw new \UnexpectedValueException('IGMP: сообщение короче 8 байт');
        }

        return new self(ord($data[0]), inet_ntop(substr($data, 4, 4)), ord($data[1]));
    }

    public function describe(): string
    {
        return match ($this->type) {
            self::QUERY => $this->group === '0.0.0.0' ? 'IGMP общий запрос членства' : "IGMP запрос членства в {$this->group}",
            self::REPORT => "IGMP отчёт: участник группы {$this->group}",
            self::LEAVE => "IGMP выход из группы {$this->group}",
            default => sprintf('IGMP тип 0x%02x', $this->type),
        };
    }
}
