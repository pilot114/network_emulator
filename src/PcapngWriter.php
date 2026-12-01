<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Oleg\NetworkEmulator\Net\Link;
use Oleg\NetworkEmulator\Net\Transmission;

/**
 * Дамп в формате pcapng (Wireshark, tshark, tcpdump).
 * Интерфейс N — канал links[N] из описания сети. Метки времени — модельное время,
 * а момент запуска передаётся опцией if_tsoffset, поэтому Wireshark показывает настоящие дату и время.
 * У каждого кадра комментарий: направление, время в пути и ожидание в очереди, пометки о помехах
 * и отбрасывании (см. comment() и parseComment()). Кадры, отброшенные очередью передатчика,
 * тоже попадают в дамп — с моментом отбрасывания и пометкой, хотя в линию они не ушли.
 */
final class PcapngWriter
{
    private const DIRECTION = '/^(?<from>[a-z0-9-]+) → (?<to>[a-z0-9-]+)(?:;|$)/u';
    private const IN_FLIGHT = '/; в пути (?<ms>[\d.]+) мс/u';
    private const QUEUED = '/; ожидание в очереди (?<ms>[\d.]+) мс, впереди кадров: (?<ahead>\d+)/u';
    private const CORRUPTED = '/; искажён помехами \(инвертирован бит (?<bit>\d+)\)/u';
    private const DROPPED = '/; отброшен очередью: (?<reason>[^;]+)/u';
    private const COLLISION = '/; разрушен столкновением/u';

    private const SECTION_HEADER = 0x0A0D0D0A;
    private const INTERFACE_DESCRIPTION = 1;
    private const ENHANCED_PACKET = 6;
    private const DECRYPTION_SECRETS = 0x0A;
    private const SECRETS_TLS = 0x544c534b;
    private const OPT_COMMENT = 1;
    private const OPT_SHB_USERAPPL = 4;
    private const OPT_IF_NAME = 2;
    private const OPT_IF_DESCRIPTION = 3;
    private const OPT_IF_TSRESOL = 9;
    private const OPT_IF_TSOFFSET = 14;

    /** @var resource */
    private $file;
    /** @var array<int, int> spl_object_id(канал) → номер интерфейса */
    private array $interfaces = [];

    /** @param list<Link> $links */
    public function __construct(private readonly string $path, array $links)
    {
        $file = @fopen($path, 'wb');
        if ($file === false) {
            throw new \RuntimeException("не удалось открыть файл дампа $path");
        }
        $this->file = $file;
        $this->block(self::SECTION_HEADER, pack('VvvP', 0x1A2B3C4D, 1, 0, -1) . self::options([self::OPT_SHB_USERAPPL => 'network-emulator']));
        $startedAt = time();
        foreach ($links as $index => $link) {
            $this->interfaces[spl_object_id($link)] = $index;
            $this->block(self::INTERFACE_DESCRIPTION, pack('vvV', $link->linktype(), 0, 0) . self::options([
                self::OPT_IF_NAME => $link->name(),
                self::OPT_IF_DESCRIPTION => $link->describe(),
                self::OPT_IF_TSRESOL => chr(9), // наносекунды
                self::OPT_IF_TSOFFSET => pack('P', $startedAt),
            ]));
        }
    }

    public function write(float $time, Transmission $transmission): void
    {
        $ns = (int) round($time * 1e9);
        $frame = $transmission->frame;
        $this->block(
            self::ENHANCED_PACKET,
            pack('VVVVV', $this->interfaces[spl_object_id($transmission->link)], $ns >> 32, $ns & 0xFFFFFFFF, strlen($frame), strlen($frame))
            . self::pad($frame) . self::options([self::OPT_COMMENT => self::comment($transmission)]),
        );
    }

    /** Комментарий кадра: читается человеком в Wireshark и разбирается parseComment(). */
    public static function comment(Transmission $t): string
    {
        $comment = "{$t->from->node->name} → {$t->to()->node->name}";
        if ($t->dropped === null) {
            $comment .= '; в пути ' . Format::ms($t->inFlight) . ' мс';
        }
        if ($t->queued > 0) {
            $comment .= '; ожидание в очереди ' . Format::ms($t->queued) . " мс, впереди кадров: {$t->ahead}";
        }
        if ($t->flippedBit !== null) {
            $comment .= "; искажён помехами (инвертирован бит {$t->flippedBit}), отброшен получателем: ошибка FCS";
        }
        if ($t->collision) {
            $comment .= '; разрушен столкновением';
        }
        if ($t->dropped !== null) {
            $comment .= "; отброшен очередью: {$t->dropped}";
        }

        return $comment;
    }

    /**
     * @return ?array{from: string, to: string, inFlight: ?float, queued: float, ahead: int, bit: ?int, collision: bool, dropped: ?string}
     *         null — комментарий записан не эмулятором; inFlight null — дамп прежней версии без времени в пути
     */
    public static function parseComment(string $comment): ?array
    {
        if (!preg_match(self::DIRECTION, $comment, $direction)) {
            return null;
        }
        $inFlight = preg_match(self::IN_FLIGHT, $comment, $m) ? (float) $m['ms'] / 1000 : null;
        $queued = preg_match(self::QUEUED, $comment, $q) ? (float) $q['ms'] / 1000 : 0.0;

        return [
            'from' => $direction['from'],
            'to' => $direction['to'],
            'inFlight' => $inFlight,
            'queued' => $queued,
            'ahead' => isset($q['ahead']) ? (int) $q['ahead'] : 0,
            'bit' => preg_match(self::CORRUPTED, $comment, $m) ? (int) $m['bit'] : null,
            'collision' => (bool) preg_match(self::COLLISION, $comment),
            'dropped' => preg_match(self::DROPPED, $comment, $m) ? $m['reason'] : null,
        ];
    }

    /**
     * Блок секретов расшифровки (Decryption Secrets Block, тип TLSK): Wireshark берёт ключи TLS
     * и QUIC прямо из дампа. Пишется до кадров, которые этими ключами зашифрованы.
     */
    public function secrets(string $keylog): void
    {
        $this->block(self::DECRYPTION_SECRETS, pack('VV', self::SECRETS_TLS, strlen($keylog)) . self::pad($keylog));
    }

    public function close(): void
    {
        fclose($this->file);
    }

    private function block(int $type, string $body): void
    {
        $length = 12 + strlen($body);
        if (fwrite($this->file, pack('VV', $type, $length) . $body . pack('V', $length)) === false) {
            throw new \RuntimeException("не удалось записать дамп {$this->path}");
        }
    }

    /** @param array<int, string> $options код → значение */
    private static function options(array $options): string
    {
        $encoded = '';
        foreach ($options as $code => $value) {
            $encoded .= pack('vv', $code, strlen($value)) . self::pad($value);
        }

        return $encoded . pack('vv', 0, 0);
    }

    private static function pad(string $data): string
    {
        return $data . str_repeat("\0", (4 - strlen($data) % 4) % 4);
    }
}
