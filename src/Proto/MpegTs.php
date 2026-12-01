<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** Поток MPEG-TS, в котором передают видео (HLS, IPTV): пакеты по 188 байт с синхробайтом 0x47. */
final class MpegTs
{
    public const PACKET_SIZE = 188;

    /** Поток заданного размера из повторяющихся пакетов (содержимое для модели не важно). */
    public static function stream(int $bytes): string
    {
        $packet = str_pad("\x47\x01\x00\x10", self::PACKET_SIZE, ' network emulator video payload');

        return substr(str_repeat($packet, intdiv($bytes, self::PACKET_SIZE) + 1), 0, $bytes);
    }
}
