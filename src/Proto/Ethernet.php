<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** Кадр Ethernet II; с тегом 802.1Q, если указан VLAN. */
final class Ethernet
{
    /** LINKTYPE_ETHERNET в pcapng. */
    public const LINKTYPE = 1;
    public const IPV4 = 0x0800;
    public const ARP = 0x0806;
    public const IPV6 = 0x86DD;
    public const VLAN = 0x8100;
    /** Минимальный размер кадра без FCS: короткие кадры дополняются нулями. */
    private const MIN_FRAME = 60;

    public function __construct(
        public readonly string $dst,
        public readonly string $src,
        public readonly int $type,
        public readonly string $payload,
        public readonly ?int $vlan = null,
    ) {
    }

    public function encode(): string
    {
        $tag = $this->vlan === null ? '' : pack('nn', self::VLAN, $this->vlan);

        return str_pad($this->dst . $this->src . $tag . pack('n', $this->type) . $this->payload, self::MIN_FRAME, "\0");
    }

    public static function decode(string $frame): self
    {
        if (strlen($frame) < 14) {
            throw new \UnexpectedValueException('Ethernet: кадр короче заголовка');
        }
        $type = unpack('n', $frame, 12)[1];
        if ($type === self::VLAN && strlen($frame) >= 18) {
            return new self(substr($frame, 0, 6), substr($frame, 6, 6), unpack('n', $frame, 16)[1], substr($frame, 18), unpack('n', $frame, 14)[1] & 0x0FFF);
        }

        return new self(substr($frame, 0, 6), substr($frame, 6, 6), $type, substr($frame, 14));
    }

    /** VLAN кадра без полного разбора; null — кадр без тега. */
    public static function vlanOf(string $frame): ?int
    {
        return strlen($frame) >= 16 && unpack('n', $frame, 12)[1] === self::VLAN ? unpack('n', $frame, 14)[1] & 0x0FFF : null;
    }

    /** Добавляет тег 802.1Q к кадру без тега. */
    public static function tag(string $frame, int $vlan): string
    {
        return substr($frame, 0, 12) . pack('nn', self::VLAN, $vlan) . substr($frame, 12);
    }

    /** Снимает тег 802.1Q. */
    public static function untag(string $frame): string
    {
        return str_pad(substr($frame, 0, 12) . substr($frame, 16), self::MIN_FRAME, "\0");
    }
}
