<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tests\Unit\Crypto;

use Oleg\NetworkEmulator\Proto\Quic;
use Oleg\NetworkEmulator\Tls\Tls13;
use PHPUnit\Framework\TestCase;

/**
 * Криптография TLS 1.3 и QUIC на опубликованных тестовых векторах: если ключи совпадают с RFC,
 * Wireshark и настоящие реализации расшифруют дамп.
 */
final class KeyScheduleTest extends TestCase
{
    public function testHkdfRfc5869CaseOne(): void
    {
        $prk = Tls13::extract(hex2bin('000102030405060708090a0b0c'), str_repeat("\x0b", 22));

        self::assertSame('077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5', bin2hex($prk));
        self::assertSame(
            '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
            bin2hex(Tls13::expand($prk, hex2bin('f0f1f2f3f4f5f6f7f8f9'), 42)),
        );
    }

    public function testTls13KeyScheduleRfc8448(): void
    {
        // RFC 8448, раздел 3 (простое рукопожатие 1-RTT)
        $early = Tls13::extract('', str_repeat("\0", 32));
        self::assertSame('33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a', bin2hex($early));

        $derived = Tls13::deriveSecret($early, 'derived', '');
        self::assertSame('6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba', bin2hex($derived));

        $handshake = Tls13::extract($derived, hex2bin('8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d'));
        self::assertSame('1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac', bin2hex($handshake));
    }

    public function testX25519Rfc7748(): void
    {
        $alice = Tls13::keyPair(hex2bin('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'));
        $bob = Tls13::keyPair(hex2bin('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb'));

        self::assertSame('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a', bin2hex($alice['public']));
        self::assertSame('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f', bin2hex($bob['public']));
        $shared = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
        self::assertSame($shared, bin2hex(Tls13::sharedSecret($alice['private'], $bob['public'])));
        self::assertSame($shared, bin2hex(Tls13::sharedSecret($bob['private'], $alice['public'])));
    }

    public function testQuicInitialKeysRfc9001(): void
    {
        // RFC 9001, приложение A.1: Destination Connection ID клиента 0x8394c8f03e515708
        $secrets = Quic::initialSecrets(hex2bin('8394c8f03e515708'));
        self::assertSame('c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea', bin2hex($secrets['client']));
        self::assertSame('3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b', bin2hex($secrets['server']));

        self::assertSame(
            ['key' => '1f369613dd76d5467730efcbe3b1a22d', 'iv' => 'fa044b2f42a3fd3b46fb255c', 'hp' => '9f50449e04a0e810283a1e9933adedd2'],
            array_map(bin2hex(...), Quic::keys($secrets['client'])),
        );
        self::assertSame(
            ['key' => 'cf3a5331653c364c88f0f379b6067e37', 'iv' => '0ac1493ca1905853b0bba03e', 'hp' => 'c206b8d9b9f0f37644430b490eeaa314'],
            array_map(bin2hex(...), Quic::keys($secrets['server'])),
        );
    }

    public function testQuicVarintsRfc9000(): void
    {
        // RFC 9000, приложение A.1
        foreach ([['c2197c5eff14e88c', 151288809941952652], ['9d7f3e7d', 494878333], ['7bbd', 15293], ['25', 37]] as [$hex, $value]) {
            self::assertSame([$value, strlen($hex) / 2], Quic::varintAt(hex2bin($hex), 0));
        }
        foreach ([0, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30] as $value) {
            $bytes = Quic::varint($value);
            self::assertSame([$value, strlen($bytes)], Quic::varintAt($bytes, 0));
        }
    }

    public function testQuicPacketProtectionRoundTrip(): void
    {
        $dcid = hex2bin('8394c8f03e515708');
        $keys = Quic::keys(Quic::initialSecrets($dcid)['client']);
        $frames = Quic::crypto(0, 'ClientHello');
        $packet = Quic::seal('initial', $dcid, 'scid', 5, $frames, $keys, 1200);

        self::assertGreaterThanOrEqual(1200, strlen($packet), 'Initial клиента дополняется до 1200 байт');
        $header = Quic::header($packet, 0, 8);
        self::assertSame(['initial', $dcid, 'scid'], [$header['level'], $header['dcid'], $header['scid']]);
        $opened = Quic::open($packet, 0, $header, $keys, 4);
        self::assertSame(5, $opened['number']);
        self::assertStringStartsWith($frames, $opened['frames']);

        $tampered = $packet;
        $tampered[100] = chr(ord($tampered[100]) ^ 1);
        self::assertNull(Quic::open($tampered, 0, $header, $keys, 4), 'изменённый пакет не проходит проверку AEAD');
    }

    public function testTlsRecordSealing(): void
    {
        $keys = Tls13::trafficKeys(str_repeat("\x42", 32));
        $sealed = Tls13::seal($keys['key'], $keys['iv'], 3, 'aad', 'secret');

        self::assertSame('secret', Tls13::open($keys['key'], $keys['iv'], 3, 'aad', $sealed));
        self::assertNull(Tls13::open($keys['key'], $keys['iv'], 4, 'aad', $sealed), 'другой номер записи — другой nonce');
        self::assertNull(Tls13::open($keys['key'], $keys['iv'], 3, 'AAD', $sealed));
    }
}
