<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * Кадры IEEE 802.11 в эфире (без FCS, как LINKTYPE_IEEE802_11 в pcapng).
 * Данные переносят кадр Ethernet: адреса по битам To DS / From DS, тип — в заголовке LLC/SNAP.
 */
final class Wifi
{
    public const LINKTYPE = 105;
    private const TYPE_DATA = 0x08;
    private const TYPE_ACK = 0xD4;
    private const TO_DS = 0x01;
    private const FROM_DS = 0x02;
    private const RETRY = 0x08;
    private const SNAP = "\xAA\xAA\x03\x00\x00\x00";

    /**
     * Кадр данных из кадра Ethernet: от станции к точке доступа (To DS) или от точки доступа (From DS).
     * Дополнение Ethernet до 60 байт в эфир не уходит.
     */
    public static function data(Ethernet $ethernet, string $bssid, bool $fromAp, int $sequence, bool $retry): string
    {
        $flags = ($fromAp ? self::FROM_DS : self::TO_DS) | ($retry ? self::RETRY : 0);
        [$addr1, $addr2, $addr3] = $fromAp ? [$ethernet->dst, $bssid, $ethernet->src] : [$bssid, $ethernet->src, $ethernet->dst];

        return pack('CCv', self::TYPE_DATA, $flags, 0) . $addr1 . $addr2 . $addr3 . pack('v', ($sequence & 0xFFF) << 4)
            . self::SNAP . pack('n', $ethernet->type) . self::unpadded($ethernet);
    }

    public static function ack(string $receiver): string
    {
        return pack('CCv', self::TYPE_ACK, 0, 0) . $receiver;
    }

    /**
     * @return array{ack: bool, retry: bool, receiver: string, ethernet: ?Ethernet}
     *         ethernet — перенесённый кадр Ethernet (для данных), receiver — адрес получателя ACK
     */
    public static function decode(string $frame): array
    {
        if (strlen($frame) >= 10 && ord($frame[0]) === self::TYPE_ACK) {
            return ['ack' => true, 'retry' => false, 'receiver' => substr($frame, 4, 6), 'ethernet' => null];
        }
        if (strlen($frame) < 32 || ord($frame[0]) !== self::TYPE_DATA || substr($frame, 24, 6) !== self::SNAP) {
            throw new \UnexpectedValueException('802.11: поддерживаются только кадры данных с LLC/SNAP и ACK');
        }
        $flags = ord($frame[1]);
        $addr = [substr($frame, 4, 6), substr($frame, 10, 6), substr($frame, 16, 6)];
        [$dst, $src] = $flags & self::FROM_DS ? [$addr[0], $addr[2]] : [$addr[2], $addr[1]];

        return [
            'ack' => false,
            'retry' => (bool) ($flags & self::RETRY),
            'receiver' => $addr[0],
            'ethernet' => new Ethernet($dst, $src, unpack('n', $frame, 30)[1], substr($frame, 32)),
        ];
    }

    /** Полезная нагрузка без дополнения до минимального кадра Ethernet. */
    private static function unpadded(Ethernet $ethernet): string
    {
        $payload = $ethernet->payload;
        $length = match ($ethernet->type) {
            Ethernet::IPV4 => strlen($payload) >= 4 ? unpack('n', $payload, 2)[1] : null,
            Ethernet::IPV6 => strlen($payload) >= 6 ? 40 + unpack('n', $payload, 4)[1] : null,
            Ethernet::ARP => 28,
            default => null,
        };

        return $length === null ? $payload : substr($payload, 0, $length);
    }
}
