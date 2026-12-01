<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * TCP-сегмент с опциями (RFC 9293, 7323, 2018): MSS, масштабирование окна, разрешение SACK,
 * блоки SACK и метки времени. Опции хранятся разобранными, кодируются в порядке Linux.
 *
 * @phpstan-type Options array{mss?: int, ws?: int, sackOk?: bool, sack?: list<array{0: int, 1: int}>, ts?: array{0: int, 1: int}}
 */
final class Tcp
{
    public const FIN = 0x01;
    public const SYN = 0x02;
    public const RST = 0x04;
    public const PSH = 0x08;
    public const ACK = 0x10;
    private const OPT_EOL = 0;
    private const OPT_NOP = 1;
    private const OPT_MSS = 2;
    private const OPT_WS = 3;
    private const OPT_SACK_OK = 4;
    private const OPT_SACK = 5;
    private const OPT_TS = 8;

    /** @param Options $options */
    public function __construct(
        public readonly int $srcPort,
        public readonly int $dstPort,
        public readonly int $seq,
        public readonly int $ack,
        public readonly int $flags,
        public readonly int $window,
        public readonly string $payload = '',
        public readonly array $options = [],
    ) {
    }

    public function encode(string $srcIp, string $dstIp): string
    {
        $options = $this->encodeOptions();
        $segment = pack('nnNNCCnnn', $this->srcPort, $this->dstPort, $this->seq & 0xFFFFFFFF, $this->ack & 0xFFFFFFFF, (5 + strlen($options) / 4) << 4, $this->flags, $this->window, 0, 0)
            . $options . $this->payload;
        $sum = Checksum::compute(Checksum::pseudoHeader($srcIp, $dstIp, Ipv4::TCP, strlen($segment)) . $segment);

        return substr_replace($segment, pack('n', $sum), 16, 2);
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 20) {
            throw new \UnexpectedValueException('TCP: сегмент короче заголовка');
        }
        $h = unpack('nsrc/ndst/Nseq/Nack/Coffset/Cflags/nwindow', $data);
        $headerLength = max(20, ($h['offset'] >> 4) * 4);

        return new self($h['src'], $h['dst'], $h['seq'], $h['ack'], $h['flags'], $h['window'], substr($data, $headerLength), self::decodeOptions(substr($data, 20, $headerLength - 20)));
    }

    /** Длина опций в байтах — на столько меньше данных помещается в сегмент. */
    public static function optionsLength(bool $timestamps, int $sackBlocks): int
    {
        return ($timestamps ? 12 : 0) + ($sackBlocks > 0 ? 4 + 8 * $sackBlocks : 0);
    }

    /** Флаги в нотации tcpdump: S, F, R, P и «.» для ACK. */
    public function flagsText(): string
    {
        $text = '';
        foreach ([self::SYN => 'S', self::FIN => 'F', self::RST => 'R', self::PSH => 'P', self::ACK => '.'] as $flag => $letter) {
            if ($this->flags & $flag) {
                $text .= $letter;
            }
        }

        return $text;
    }

    /** Опции для ленты кадров: mss 1460, sackOK, wscale 7, sack 3000-4460. */
    public function optionsText(int $relativeTo = 0): string
    {
        $parts = [];
        if (isset($this->options['mss'])) {
            $parts[] = "mss {$this->options['mss']}";
        }
        if ($this->options['sackOk'] ?? false) {
            $parts[] = 'sackOK';
        }
        if (isset($this->options['ws'])) {
            $parts[] = "wscale {$this->options['ws']}";
        }
        if (isset($this->options['sack'])) {
            $parts[] = 'sack ' . implode(' ', array_map(static fn(array $b) => ($b[0] - $relativeTo) . '-' . ($b[1] - $relativeTo), $this->options['sack']));
        }

        return implode(', ', $parts);
    }

    private function encodeOptions(): string
    {
        $o = $this->options;
        $bytes = '';
        if (isset($o['mss'])) {
            $bytes .= pack('CCn', self::OPT_MSS, 4, $o['mss']);
        }
        if (($o['sackOk'] ?? false) && isset($o['ts'])) {
            $bytes .= pack('CCCCNN', self::OPT_SACK_OK, 2, self::OPT_TS, 10, $o['ts'][0] & 0xFFFFFFFF, $o['ts'][1] & 0xFFFFFFFF);
        } elseif ($o['sackOk'] ?? false) {
            $bytes .= pack('CCCC', self::OPT_NOP, self::OPT_NOP, self::OPT_SACK_OK, 2);
        } elseif (isset($o['ts'])) {
            $bytes .= pack('CCCCNN', self::OPT_NOP, self::OPT_NOP, self::OPT_TS, 10, $o['ts'][0] & 0xFFFFFFFF, $o['ts'][1] & 0xFFFFFFFF);
        }
        if (isset($o['ws'])) {
            $bytes .= pack('CCCC', self::OPT_NOP, self::OPT_WS, 3, $o['ws']);
        }
        if (!empty($o['sack'])) {
            $bytes .= pack('CCCC', self::OPT_NOP, self::OPT_NOP, self::OPT_SACK, 2 + 8 * count($o['sack']));
            foreach ($o['sack'] as [$left, $right]) {
                $bytes .= pack('NN', $left & 0xFFFFFFFF, $right & 0xFFFFFFFF);
            }
        }

        return $bytes . str_repeat(chr(self::OPT_EOL), (4 - strlen($bytes) % 4) % 4);
    }

    /** @return Options */
    private static function decodeOptions(string $bytes): array
    {
        $options = [];
        for ($i = 0; $i < strlen($bytes);) {
            $kind = ord($bytes[$i]);
            if ($kind === self::OPT_EOL) {
                break;
            }
            if ($kind === self::OPT_NOP) {
                $i++;
                continue;
            }
            $length = ord($bytes[$i + 1] ?? "\0");
            if ($length < 2 || $i + $length > strlen($bytes)) {
                break;
            }
            $value = substr($bytes, $i + 2, $length - 2);
            match ($kind) {
                self::OPT_MSS => $options['mss'] = unpack('n', $value)[1],
                self::OPT_WS => $options['ws'] = ord($value),
                self::OPT_SACK_OK => $options['sackOk'] = true,
                self::OPT_SACK => $options['sack'] = array_map(static fn(string $b) => array_values(unpack('N2', $b)), str_split($value, 8)),
                self::OPT_TS => $options['ts'] = array_values(unpack('N2', $value)),
                default => null,
            };
            $i += $length;
        }

        return $options;
    }
}
