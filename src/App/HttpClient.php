<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Net\IpNode;

/** Однократный HTTP GET — загрузка страницы или файла по HTTP/1.1, HTTP/2 (TLS) или HTTP/3 (QUIC). */
final class HttpClient
{
    public const VERSIONS = ['1.1', '2', '3'];

    public static function get(IpNode $node, string $host, string $path, string $version = '1.1'): void
    {
        $url = ($version === '1.1' ? 'http' : 'https') . "://$host$path";
        $label = $version === '1.1' ? 'HTTP' : "HTTP/$version";
        $session = self::session($node, $host, $version, static fn(string $reason) => $node->log("$label GET $url → ошибка: $reason"));
        $session->get($path, static function (string $status, string $body, float $elapsed) use ($node, $url, $label): void {
            $node->log(sprintf('%s GET %s → %s, %s за %.3f с (%s)', $label, $url, $status, Format::bytes(strlen($body)), $elapsed, Format::rate(strlen($body), $elapsed)));
        }, close: true);
    }

    /** Клиентское соединение нужной версии HTTP: у всех одинаковый get(). */
    public static function session(IpNode $node, string $host, string $version, \Closure $onError): HttpSession|Http2Session|Http3Session
    {
        return match ($version) {
            '1.1' => new HttpSession($node, $host, 80, $onError),
            '2' => new Http2Session($node, $host, $onError),
            '3' => new Http3Session($node, $host, $onError),
        };
    }
}
