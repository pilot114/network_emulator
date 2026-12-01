<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tests\Unit;

use Oleg\NetworkEmulator\FrameDescriber;
use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Tcp;
use Oleg\NetworkEmulator\Proto\Udp;
use PHPUnit\Framework\TestCase;

/** Описание кадров для ленты и веб-интерфейса: разговор, направление, относительные номера TCP. */
final class FrameDescriberTest extends TestCase
{
    private const CLIENT = '10.0.0.2';
    private const SERVER = '10.0.0.1';

    public function testRelativeSequenceNumbersSurviveWraparound(): void
    {
        $describer = new FrameDescriber();
        $clientIsn = 0xFFFFFF00;
        $serverIsn = 1000;

        $syn = $describer->describe($this->tcp(self::CLIENT, 49152, self::SERVER, 80, $clientIsn, 0, Tcp::SYN));
        $synAck = $describer->describe($this->tcp(self::SERVER, 80, self::CLIENT, 49152, $serverIsn, $clientIsn + 1, Tcp::SYN | Tcp::ACK));
        // номер клиента перешёл через 2^32: абсолютный 0x00000001 — относительный 257
        $data = $describer->describe($this->tcp(self::CLIENT, 49152, self::SERVER, 80, 0x00000001, $serverIsn + 1, Tcp::ACK | Tcp::PSH, str_repeat('x', 100)));
        $ack = $describer->describe($this->tcp(self::SERVER, 80, self::CLIENT, 49152, $serverIsn + 1, 0x00000065, Tcp::ACK));

        self::assertSame(['seq' => 0, 'ack' => null, 'len' => 0], $syn['tcp']);
        self::assertSame(['seq' => 0, 'ack' => 1, 'len' => 0], $synAck['tcp']);
        self::assertSame(['seq' => 257, 'ack' => 1, 'len' => 100], $data['tcp']);
        self::assertSame(['seq' => 1, 'ack' => 357, 'len' => 0], $ack['tcp']);
        self::assertStringContainsString('seq=257:357 ack=1 len=100', $data['text']);
    }

    public function testFlowIsSharedByBothDirectionsAndDirectionDiffers(): void
    {
        $describer = new FrameDescriber();
        $request = $describer->describe($this->tcp(self::CLIENT, 49152, self::SERVER, 80, 1, 0, Tcp::SYN));
        $reply = $describer->describe($this->tcp(self::SERVER, 80, self::CLIENT, 49152, 1, 2, Tcp::SYN | Tcp::ACK));

        self::assertSame('TCP 10.0.0.1:80 ⇄ 10.0.0.2:49152', $request['flow']);
        self::assertSame($request['flow'], $reply['flow']);
        // направление 0 — от первого конца в записи разговора ко второму
        self::assertSame([1, 0], [$request['direction'], $reply['direction']]);
    }

    public function testUdpHasDirectionButNoTcpNumbers(): void
    {
        $udp = (new Udp(16384, 16384, str_repeat("\x80", 20)))->encode(self::CLIENT, self::SERVER);
        $info = (new FrameDescriber())->describe($this->frame(new Ipv4(self::CLIENT, self::SERVER, Ipv4::UDP, $udp)));

        self::assertSame('UDP 10.0.0.1:16384 ⇄ 10.0.0.2:16384', $info['flow']);
        self::assertSame(1, $info['direction']);
        self::assertArrayNotHasKey('tcp', $info);
    }

    public function testDescriberForgetsTcpNumbersOfPreviousFrame(): void
    {
        $describer = new FrameDescriber();
        $describer->describe($this->tcp(self::CLIENT, 49152, self::SERVER, 80, 1, 0, Tcp::SYN));
        $udp = (new Udp(5000, 5001, 'x'))->encode(self::CLIENT, self::SERVER);
        $info = $describer->describe($this->frame(new Ipv4(self::CLIENT, self::SERVER, Ipv4::UDP, $udp)));

        self::assertArrayNotHasKey('tcp', $info);
    }

    private function tcp(string $src, int $srcPort, string $dst, int $dstPort, int $seq, int $ack, int $flags, string $payload = ''): string
    {
        $segment = (new Tcp($srcPort, $dstPort, $seq, $ack, $flags, 65535, $payload))->encode($src, $dst);

        return $this->frame(new Ipv4($src, $dst, Ipv4::TCP, $segment));
    }

    private function frame(Ipv4 $packet): string
    {
        return (new Ethernet(hex2bin('020000000001'), hex2bin('020000000002'), Ethernet::IPV4, $packet->encode()))->encode();
    }
}
