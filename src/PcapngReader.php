<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Oleg\NetworkEmulator\Net\Tunnel;
use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Wifi;

/**
 * Потоковое чтение pcapng (little-endian): блоки читаются по одному, поэтому дампы
 * в сотни мегабайт не загружаются в память. Байты отдельного кадра читаются по смещению.
 */
final class PcapngReader
{
    private const SECTION_HEADER = 0x0A0D0D0A;
    private const INTERFACE_DESCRIPTION = 1;
    private const ENHANCED_PACKET = 6;
    private const BYTE_ORDER_MAGIC = 0x1A2B3C4D;
    private const MAX_FRAME = 65535;

    /** @var resource */
    private $file;
    private readonly int $size;

    public function __construct(private readonly string $path)
    {
        $file = @fopen($path, 'rb');
        if ($file === false) {
            throw new \RuntimeException("не удалось прочитать дамп $path");
        }
        $this->file = $file;
        $this->size = fstat($file)['size'];
    }

    /** Отпечаток файла: меняется, когда дамп перезаписан новым прогоном. */
    public function version(): string
    {
        $stat = fstat($this->file);

        return md5("{$stat['size']}:{$stat['mtime']}");
    }

    /** @return list<array{name: string, linktype: int}> интерфейсы; блоки пакетов пропускаются без чтения */
    public function interfaces(): array
    {
        $interfaces = [];
        foreach ($this->blocks(packetBodies: false) as ['type' => $type, 'body' => $body]) {
            if ($type === self::INTERFACE_DESCRIPTION) {
                $interfaces[] = [
                    'name' => $this->interfaceOptions($body)[2] ?? 'интерфейс ' . count($interfaces),
                    'linktype' => unpack('v', $body)[1],
                ];
            }
        }

        return $interfaces;
    }

    /**
     * @return \Generator<int, array{interface: int, time: float, data: string, comment: ?string, offset: int}>
     *         time — без if_tsoffset (для дампов эмулятора это модельное время), offset — смещение данных кадра в файле
     */
    public function packets(): \Generator
    {
        $unitsPerSecond = [];
        foreach ($this->blocks(packetBodies: true) as ['type' => $type, 'offset' => $offset, 'body' => $body]) {
            if ($type === self::INTERFACE_DESCRIPTION) {
                $unitsPerSecond[] = self::resolution($this->interfaceOptions($body)[9] ?? null);
            } elseif ($type === self::ENHANCED_PACKET) {
                if (strlen($body) < 20) {
                    throw $this->corrupted($offset, 'короткий блок пакета');
                }
                $h = unpack('Vinterface/Vhigh/Vlow/Vcaptured', $body);
                if (!isset($unitsPerSecond[$h['interface']]) || 20 + $h['captured'] > strlen($body)) {
                    throw $this->corrupted($offset, 'пакет ссылается на неизвестный интерфейс или выходит за блок');
                }
                yield [
                    'interface' => $h['interface'],
                    'time' => (($h['high'] << 32) | $h['low']) / $unitsPerSecond[$h['interface']],
                    'data' => substr($body, 20, $h['captured']),
                    'comment' => self::options($body, 20 + $h['captured'] + (4 - $h['captured'] % 4) % 4)[1] ?? null,
                    'offset' => $offset + 8 + 20,
                ];
            }
        }
    }

    /** Байты кадра по смещению из packets(). */
    public function bytes(int $offset, int $length): string
    {
        if ($offset < 0 || $length < 1 || $length > self::MAX_FRAME || $offset + $length > $this->size) {
            throw new \RuntimeException('запрошенный кадр вне дампа');
        }
        fseek($this->file, $offset);

        return (string) fread($this->file, $length);
    }

    /** @return \Generator<int, array{type: int, offset: int, body: string}> тело пропущенных блоков пакетов — пустая строка */
    private function blocks(bool $packetBodies): \Generator
    {
        for ($offset = 0; $offset < $this->size; $offset += $length) {
            fseek($this->file, $offset);
            $header = (string) fread($this->file, 12);
            if (strlen($header) < 12) {
                throw $this->corrupted($offset, 'обрезанный блок');
            }
            ['type' => $type, 'length' => $length, 'magic' => $magic] = unpack('Vtype/Vlength/Vmagic', $header);
            if ($type === self::SECTION_HEADER && $magic !== self::BYTE_ORDER_MAGIC) {
                throw new \RuntimeException("{$this->path}: поддерживаются только дампы pcapng с порядком байтов little-endian");
            }
            if ($length < 12 || $length % 4 !== 0 || $offset + $length > $this->size) {
                throw $this->corrupted($offset, "некорректная длина блока $length");
            }
            $body = '';
            if ($type !== self::ENHANCED_PACKET || $packetBodies) {
                fseek($this->file, $offset + 8);
                $body = (string) fread($this->file, $length - 12);
            }
            yield ['type' => $type, 'offset' => $offset, 'body' => $body];
        }
    }

    /** @return array<int, string> */
    private function interfaceOptions(string $body): array
    {
        if (strlen($body) < 8 || !in_array(unpack('v', $body)[1], [Ethernet::LINKTYPE, Wifi::LINKTYPE, Tunnel::LINKTYPE_RAW], true)) {
            throw new \RuntimeException("{$this->path}: поддерживаются только интерфейсы Ethernet, IEEE 802.11 и raw IP (туннели)");
        }

        return self::options($body, 8);
    }

    /** @return array<int, string> код опции → первое значение */
    private static function options(string $body, int $offset): array
    {
        $options = [];
        while ($offset + 4 <= strlen($body)) {
            ['code' => $code, 'length' => $length] = unpack('vcode/vlength', $body, $offset);
            if ($code === 0) {
                break;
            }
            $options[$code] ??= substr($body, $offset + 4, $length);
            $offset += 4 + $length + (4 - $length % 4) % 4;
        }

        return $options;
    }

    /** if_tsresol: старший бит 0 — степень 10, 1 — степень 2; по умолчанию микросекунды. */
    private static function resolution(?string $tsresol): float
    {
        if ($tsresol === null || $tsresol === '') {
            return 1e6;
        }
        $value = ord($tsresol);

        return $value & 0x80 ? 2 ** ($value & 0x7F) : 10 ** $value;
    }

    private function corrupted(int $offset, string $reason): \RuntimeException
    {
        return new \RuntimeException("{$this->path}: дамп повреждён (смещение $offset): $reason");
    }
}
