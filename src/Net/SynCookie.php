<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

/**
 * SYN cookie: когда очередь полуоткрытых соединений заполнена, сервер не запоминает SYN, а прячет
 * всё нужное в свой начальный номер последовательности и восстанавливает соединение из ACK клиента.
 *
 * Номер (31 бит — в модели начальные номера меньше 2^31): 4 бита счётчика времени (шаг 64 с),
 * 2 бита — номер MSS из таблицы, 25 бит — хеш с секретом узла от адресов, портов, начального номера
 * клиента и счётчика. Подделать ACK без SYN/ACK нельзя: хеша не знает никто, кроме сервера.
 * Опции SACK, масштаб окна и метки времени в cookie не помещаются, такое соединение идёт без них.
 */
final class SynCookie
{
    /** MSS, которые умеет передать cookie (как таблица msstab в Linux). */
    private const MSS = [536, 1300, 1440, 1460];
    private const PERIOD = 64.0;

    /** @return array{seq: int, mss: int} начальный номер сервера и MSS, который он объявит */
    public static function make(string $secret, string $tuple, int $clientIsn, int $peerMss, float $now): array
    {
        $index = 0;
        foreach (self::MSS as $i => $mss) {
            if ($mss <= $peerMss) {
                $index = $i;
            }
        }
        $counter = (int) floor($now / self::PERIOD) & 0xF;

        return ['seq' => ($counter << 27) | ($index << 25) | self::hash($secret, $tuple, $clientIsn, $counter), 'mss' => self::MSS[$index]];
    }

    /** MSS из cookie, если ACK отвечает на SYN/ACK этого узла не позже двух периодов назад; иначе null. */
    public static function check(string $secret, string $tuple, int $clientIsn, int $cookie, float $now): ?int
    {
        $counter = $cookie >> 27 & 0xF;
        $current = (int) floor($now / self::PERIOD) & 0xF;
        if ($cookie > 0x7FFFFFFF || ($counter !== $current && $counter !== (($current - 1) & 0xF))) {
            return null;
        }

        return ($cookie & 0x1FFFFFF) === self::hash($secret, $tuple, $clientIsn, $counter) ? self::MSS[$cookie >> 25 & 3] : null;
    }

    private static function hash(string $secret, string $tuple, int $clientIsn, int $counter): int
    {
        return unpack('N', hash_hmac('sha256', "$tuple|$clientIsn|$counter", $secret, true))[1] & 0x1FFFFFF;
    }
}
