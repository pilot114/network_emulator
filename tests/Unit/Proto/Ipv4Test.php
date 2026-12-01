<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tests\Unit\Proto;

use Oleg\NetworkEmulator\Proto\Checksum;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Tcp;
use Oleg\NetworkEmulator\Proto\Udp;
use PHPUnit\Framework\TestCase;

/** Заголовки IPv4, TCP и UDP: контрольные суммы, опции, фрагментация. */
final class Ipv4Test extends TestCase
{
    public function testChecksumFromRfc1071(): void
    {
        // RFC 1071, раздел 3: сумма слов 00 01 f2 03 f4 f5 f6 f7 — 0xddf2, контрольная сумма — её дополнение
        self::assertSame(0x220d, Checksum::compute(hex2bin('0001f203f4f5f6f7')));
        // нечётная длина дополняется нулевым байтом
        self::assertSame(Checksum::compute("\x01\x02\x03\x00"), Checksum::compute("\x01\x02\x03"));
    }

    public function testHeaderMatchesKnownPacket(): void
    {
        // заголовок UDP-пакета 192.168.0.1 → 192.168.0.199 длиной 115 байт с флагом DF и суммой 0xb861
        $packet = new Ipv4('192.168.0.1', '192.168.0.199', Ipv4::UDP, str_repeat("\0", 95), 64, 0, dontFragment: true);

        self::assertSame('45000073000040004011b861c0a80001c0a800c7', bin2hex(substr($packet->encode(), 0, 20)));
    }

    public function testDecodeIsInverseOfEncode(): void
    {
        $packet = new Ipv4('10.0.0.1', '10.0.0.2', Ipv4::TCP, 'payload', 17, 0x1234, true, 0, false);
        $decoded = Ipv4::decode($packet->encode());

        self::assertEquals($packet, $decoded);
        self::assertSame(0, Checksum::compute(substr($packet->encode(), 0, 20)), 'сумма заголовка с полем суммы равна нулю');
    }

    public function testFragmentsCoverPayloadWithEightByteOffsets(): void
    {
        $payload = random_bytes(3000);
        $fragments = (new Ipv4('10.0.0.1', '10.0.0.2', Ipv4::UDP, $payload, id: 7))->fragment(1500);

        self::assertSame([0, 1480, 2960], array_map(static fn(Ipv4 $f) => $f->offset, $fragments));
        self::assertSame([true, true, false], array_map(static fn(Ipv4 $f) => $f->moreFragments, $fragments));
        self::assertSame($payload, implode('', array_map(static fn(Ipv4 $f) => $f->payload, $fragments)));
        foreach ($fragments as $fragment) {
            self::assertLessThanOrEqual(1500, $fragment->length());
            self::assertSame(7, $fragment->id);
        }
    }

    public function testRefragmentingMiddleFragmentKeepsMoreFragmentsFlag(): void
    {
        $middle = new Ipv4('10.0.0.1', '10.0.0.2', Ipv4::UDP, random_bytes(1480), id: 9, offset: 1480, moreFragments: true);
        $pieces = $middle->fragment(576);

        self::assertSame([1480, 2032, 2584], array_map(static fn(Ipv4 $f) => $f->offset, $pieces));
        self::assertTrue($pieces[2]->moreFragments, 'за последним куском средней части идут другие фрагменты');
    }

    public function testTcpOptionsRoundTripAndChecksum(): void
    {
        $options = ['mss' => 1460, 'sackOk' => true, 'ts' => [123456, 654321], 'ws' => 7, 'sack' => [[1000, 2000], [3000, 4000]]];
        $segment = new Tcp(49152, 443, 0xFFFFFFF0, 77, Tcp::SYN | Tcp::ACK, 65535, 'data', $options);
        $bytes = $segment->encode('10.0.0.1', '10.0.0.2');
        $decoded = Tcp::decode($bytes);

        self::assertSame(0, (strlen($bytes) - strlen('data')) % 4, 'заголовок с опциями выровнен по 4 байтам');
        self::assertSame(0, Checksum::compute(Checksum::pseudoHeader('10.0.0.1', '10.0.0.2', Ipv4::TCP, strlen($bytes)) . $bytes));
        self::assertSame([0xFFFFFFF0, 77, 'data', 'S.'], [$decoded->seq, $decoded->ack, $decoded->payload, $decoded->flagsText()]);
        self::assertSame(1460, $decoded->options['mss']);
        self::assertSame(7, $decoded->options['ws']);
        self::assertTrue($decoded->options['sackOk']);
        self::assertSame([123456, 654321], $decoded->options['ts']);
        self::assertSame([[1000, 2000], [3000, 4000]], $decoded->options['sack']);
    }

    public function testUdpChecksumOverIpv6PseudoHeader(): void
    {
        $bytes = (new Udp(5353, 53, 'query'))->encode('2001:db8::1', '2001:db8::2');

        self::assertSame(0, Checksum::compute(Checksum::pseudoHeader('2001:db8::1', '2001:db8::2', Ipv4::UDP, strlen($bytes)) . $bytes));
        self::assertSame('query', Udp::decode($bytes)->payload);
    }

    public function testTruncatedHeadersAreRejected(): void
    {
        $this->expectException(\UnexpectedValueException::class);
        Tcp::decode(str_repeat("\0", 19));
    }
}
