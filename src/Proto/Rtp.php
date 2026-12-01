<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** RTP-пакет (RFC 3550) без CSRC и расширений. */
final class Rtp
{
    public const PAYLOAD_MP2T = 33;
    public const HEADER_SIZE = 12;

    public function __construct(
        public readonly int $payloadType,
        public readonly int $sequence,
        public readonly int $timestamp,
        public readonly int $ssrc,
        public readonly string $payload,
    ) {
    }

    public function encode(): string
    {
        return pack('CCnNN', 0x80, $this->payloadType, $this->sequence & 0xFFFF, $this->timestamp & 0xFFFFFFFF, $this->ssrc)
            . $this->payload;
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < self::HEADER_SIZE || ord($data[0]) >> 6 !== 2) {
            throw new \UnexpectedValueException('RTP: некорректный заголовок');
        }
        $h = unpack('Cflags/Ctype/nsequence/Ntimestamp/Nssrc', $data); // type: бит маркера и тип нагрузки

        return new self($h['type'] & 0x7F, $h['sequence'], $h['timestamp'], $h['ssrc'], substr($data, self::HEADER_SIZE + 4 * ($h['flags'] & 0x0F)));
    }
}
