<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

final class Arp
{
    public const REQUEST = 1;
    public const REPLY = 2;

    public function __construct(
        public readonly int $op,
        public readonly string $senderMac,
        public readonly string $senderIp,
        public readonly string $targetMac,
        public readonly string $targetIp,
    ) {
    }

    public function encode(): string
    {
        return pack('nnCCn', 1, Ethernet::IPV4, 6, 4, $this->op)
            . $this->senderMac . inet_pton($this->senderIp)
            . $this->targetMac . inet_pton($this->targetIp);
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 28) {
            throw new \UnexpectedValueException('ARP: пакет короче 28 байт');
        }

        return new self(
            unpack('n', $data, 6)[1],
            substr($data, 8, 6),
            inet_ntop(substr($data, 14, 4)),
            substr($data, 18, 6),
            inet_ntop(substr($data, 24, 4)),
        );
    }
}
