<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Proto\MpegTs;

/**
 * Содержимое веб-сервера на порту 80: страница, файлы заданного размера и видео HLS.
 * Видео: /video/<имя>/master.m3u8 перечисляет варианты качества, сегменты —
 * /video/<имя>/<качество>/<n>.ts по SEGMENT_SECONDS секунд с размером по битрейту варианта.
 */
final class WebContent
{
    public const SEGMENT_SECONDS = 2;
    private const MAX_BODY = 10_000_000;
    /** Варианты качества: битрейт (бит/с) и разрешение. */
    private const VIDEO = [
        '240p' => [400_000, '426x240'],
        '360p' => [800_000, '640x360'],
        '480p' => [1_400_000, '854x480'],
        '720p' => [2_800_000, '1280x720'],
    ];
    /** @return \Closure(string, string): array{0: string, 1: string, 2: string} */
    public static function site(string $hostName): \Closure
    {
        return static fn(string $path, string $client): array => self::respond($hostName, $path);
    }

    /** @return array{0: string, 1: string, 2: string} */
    private static function respond(string $hostName, string $path): array
    {
        if ($path === '/') {
            return ['200 OK', 'text/plain; charset=utf-8', "$hostName: тестовый сервер. /bytes/N — файл из N байт, /video/<имя>/master.m3u8 — видео HLS\n"];
        }
        if (preg_match('~^/bytes/(\d{1,8})$~', $path, $m) && (int) $m[1] <= self::MAX_BODY) {
            return ['200 OK', 'application/octet-stream', self::fill((int) $m[1], "network emulator payload 0123456789\n")];
        }
        if (preg_match('~^/video/[\w-]{1,32}/master\.m3u8$~', $path)) {
            $playlist = "#EXTM3U\n#EXT-X-VERSION:3\n";
            foreach (self::VIDEO as $name => [$bandwidth, $resolution]) {
                $playlist .= "#EXT-X-STREAM-INF:BANDWIDTH=$bandwidth,RESOLUTION=$resolution\n$name/index.m3u8\n";
            }

            return ['200 OK', 'application/vnd.apple.mpegurl', $playlist];
        }
        if (preg_match('~^/video/[\w-]{1,32}/(\w+)/\d{1,5}\.ts$~', $path, $m) && isset(self::VIDEO[$m[1]])) {
            return ['200 OK', 'video/mp2t', MpegTs::stream(intdiv(self::VIDEO[$m[1]][0] * self::SEGMENT_SECONDS, 8))];
        }

        return ['404 Not Found', 'text/plain; charset=utf-8', "not found\n"];
    }

    private static function fill(int $size, string $pattern): string
    {
        return substr(str_repeat($pattern, intdiv($size, strlen($pattern)) + 1), 0, $size);
    }
}
