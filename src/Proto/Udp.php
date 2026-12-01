<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

final class Udp
{
    public function __construct(
        public readonly int $srcPort,
        public readonly int $dstPort,
        public readonly string $payload,
    ) {
    }

    public function encode(string $srcIp, string $dstIp): string
    {
        $length = 8 + strlen($this->payload);
        $datagram = pack('nnnn', $this->srcPort, $this->dstPort, $length, 0) . $this->payload;
        $sum = Checksum::compute(Checksum::pseudoHeader($srcIp, $dstIp, Ipv4::UDP, $length) . $datagram);

        // Нулевая сумма в UDP означает «не вычислялась», поэтому передаётся как 0xFFFF.
        return substr_replace($datagram, pack('n', $sum === 0 ? 0xFFFF : $sum), 6, 2);
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 8) {
            throw new \UnexpectedValueException('UDP: датаграмма короче заголовка');
        }
        $h = unpack('nsrc/ndst/nlength', $data);

        return new self($h['src'], $h['dst'], substr($data, 8, max(0, $h['length'] - 8)));
    }
}
