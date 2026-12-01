<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tests\Unit\Proto;

use Oleg\NetworkEmulator\Proto\Dns;
use PHPUnit\Framework\TestCase;

final class DnsTest extends TestCase
{
    public function testReferralWithGlueRoundTrip(): void
    {
        $referral = new Dns(
            0xBEEF, true, 'www.corp.example',
            authority: [['name' => 'corp.example', 'type' => Dns::TYPE_NS, 'ttl' => 3600, 'data' => 'ns.corp.example']],
            additional: [
                ['name' => 'ns.corp.example', 'type' => Dns::TYPE_A, 'ttl' => 3600, 'data' => '10.10.0.53'],
                ['name' => 'ns.corp.example', 'type' => Dns::TYPE_AAAA, 'ttl' => 3600, 'data' => '2001:db8::53'],
            ],
            recursionDesired: false,
        );
        $decoded = Dns::decode($referral->encode());

        self::assertEquals($referral, $decoded);
        self::assertNull($decoded->address());
        self::assertSame('DNS ответ #beef www.corp.example: отсылка к зоне corp.example, NS ns.corp.example', $decoded->describe());
    }

    public function testAnswerUsesNameCompression(): void
    {
        $answer = new Dns(1, true, 'www.example', Dns::TYPE_AAAA, answers: [
            ['name' => 'www.example', 'type' => Dns::TYPE_AAAA, 'ttl' => 300, 'data' => '2001:db8::80'],
        ], authoritative: true);
        $bytes = $answer->encode();

        self::assertStringContainsString("\xC0\x0C", $bytes, 'имя записи — указатель на имя вопроса');
        self::assertSame('2001:db8::80', Dns::decode($bytes)->address());
        self::assertSame(300, Dns::decode($bytes)->ttl());
    }

    public function testNxdomain(): void
    {
        $decoded = Dns::decode((new Dns(2, true, 'nope.example', rcode: Dns::NXDOMAIN))->encode());

        self::assertSame(Dns::NXDOMAIN, $decoded->rcode);
        self::assertSame('DNS ответ #0002 nope.example NXDOMAIN', $decoded->describe());
    }

    public function testPointerLoopIsRejected(): void
    {
        // имя вопроса — указатель сам на себя: разбор должен остановиться, а не зациклиться
        $message = pack('nnnnnn', 1, 0, 1, 0, 0, 0) . "\xC0\x0C" . pack('nn', 1, 1);

        $this->expectException(\UnexpectedValueException::class);
        Dns::decode($message);
    }

    public function testTruncatedRecordIsRejected(): void
    {
        $bytes = (new Dns(3, true, 'a.example', answers: [['name' => 'a.example', 'type' => Dns::TYPE_A, 'ttl' => 1, 'data' => '10.0.0.1']]))->encode();

        $this->expectException(\UnexpectedValueException::class);
        Dns::decode(substr($bytes, 0, -8));
    }
}
