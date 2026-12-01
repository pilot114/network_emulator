<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * RST BPDU (IEEE 802.1D-2004, RSTP): кадр 802.3 с LLC 42-42-03 на адрес 01:80:c2:00:00:00.
 * Вектор приоритета: корень, стоимость пути до него, мост-отправитель, его порт.
 */
final class Bpdu
{
    public const GROUP = "\x01\x80\xc2\x00\x00\x00";
    public const ROLE_ALTERNATE = 1;
    public const ROLE_ROOT = 2;
    public const ROLE_DESIGNATED = 3;
    private const LLC = "\x42\x42\x03";
    private const TC = 0x01;
    private const PROPOSAL = 0x02;
    private const LEARNING = 0x10;
    private const FORWARDING = 0x20;
    private const AGREEMENT = 0x40;
    private const ROLES = [0 => '?', 1 => 'Alternate', 2 => 'Root', 3 => 'Designated'];

    /**
     * @param string $root идентификатор корня: приоритет (2 байта) и MAC
     * @param int $portId приоритет порта (старшие 4 бита) и номер
     */
    public function __construct(
        public readonly string $root,
        public readonly int $cost,
        public readonly string $bridge,
        public readonly int $portId,
        public readonly int $role,
        public readonly bool $proposal = false,
        public readonly bool $agreement = false,
        public readonly bool $learning = false,
        public readonly bool $forwarding = false,
        public readonly bool $topologyChange = false,
    ) {
    }

    /** Кадр Ethernet 802.3 (длина вместо типа) с LLC и BPDU. */
    public function frame(string $src): string
    {
        $flags = ($this->topologyChange ? self::TC : 0) | ($this->proposal ? self::PROPOSAL : 0) | ($this->role << 2)
            | ($this->learning ? self::LEARNING : 0) | ($this->forwarding ? self::FORWARDING : 0) | ($this->agreement ? self::AGREEMENT : 0);
        $bpdu = pack('nCCC', 0, 2, 2, $flags) . $this->root . pack('N', $this->cost) . $this->bridge
            . pack('nnnnnC', $this->portId, 0, 20 * 256, 2 * 256, 15 * 256, 0);

        return (new Ethernet(self::GROUP, $src, strlen(self::LLC . $bpdu), self::LLC . $bpdu))->encode();
    }

    public static function isBpdu(Ethernet $ethernet): bool
    {
        return $ethernet->type <= 1500 && str_starts_with($ethernet->payload, self::LLC);
    }

    public static function decode(string $payload): self
    {
        $bpdu = substr($payload, 3);
        if (strlen($bpdu) < 35) {
            throw new \UnexpectedValueException('BPDU: сообщение обрезано');
        }
        $flags = ord($bpdu[4]);

        return new self(
            substr($bpdu, 5, 8),
            unpack('N', $bpdu, 13)[1],
            substr($bpdu, 17, 8),
            unpack('n', $bpdu, 25)[1],
            ($flags >> 2) & 0x03,
            (bool) ($flags & self::PROPOSAL),
            (bool) ($flags & self::AGREEMENT),
            (bool) ($flags & self::LEARNING),
            (bool) ($flags & self::FORWARDING),
            (bool) ($flags & self::TC),
        );
    }

    /** Мост в записи «приоритет.MAC». */
    public static function bridgeName(string $id): string
    {
        return unpack('n', $id)[1] . '.' . Mac::format(substr($id, 2));
    }

    public function describe(): string
    {
        $flags = array_keys(array_filter([
            'proposal' => $this->proposal, 'agreement' => $this->agreement, 'forwarding' => $this->forwarding, 'TC' => $this->topologyChange,
        ]));

        return sprintf(
            'RSTP %s: корень %s, стоимость %d, мост %s, порт %d%s',
            self::ROLES[$this->role],
            self::bridgeName($this->root),
            $this->cost,
            self::bridgeName($this->bridge),
            $this->portId & 0xFFF,
            $flags === [] ? '' : ' [' . implode(', ', $flags) . ']',
        );
    }
}
