<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Checksum;
use Oleg\NetworkEmulator\Proto\Icmp;
use Oleg\NetworkEmulator\Proto\Ipv4;

/**
 * NAT с трансляцией портов (PAT, «маскарадинг») на внешнем порту маршрутизатора, только IPv4.
 *
 * Исходящий пакет из внутренней сети получает адрес внешнего порта, а порт источника (у ICMP echo —
 * идентификатор) — свободный внешний порт; по возможности тот же, что был. Ответ на внешний
 * адрес и порт находит запись трансляции и уходит внутреннему узлу. ICMP-ошибки о транслированных
 * пакетах (time exceeded, fragmentation needed) исправляются вместе с процитированным пакетом —
 * поэтому сквозь NAT работают traceroute и Path MTU Discovery.
 *
 * Без записи входящее соединение до внутреннего узла не дойдёт: так видно, почему пир BitTorrent
 * за NAT только качает, но не принимает соединений. Проброс портов (port forwarding) — постоянная
 * запись «внешний порт → внутренний адрес и порт». Фрагменты перед трансляцией собираются.
 */
final class Nat
{
    /** Время жизни записи без пакетов, с. */
    private const TIMEOUT = [Ipv4::TCP => 300.0, Ipv4::UDP => 30.0, Ipv4::ICMP => 30.0];
    private const DYNAMIC_PORTS = [1024, 65535];

    /** @var array<string, array{ip: string, port: int, expires: float}> «протокол|внешний порт» → внутренний адрес */
    private array $byOutside = [];
    /** @var array<string, int> «протокол|внутренний адрес|порт» → внешний порт */
    private array $byInside = [];
    private int $nextPort = 61000;

    /** @param list<array{protocol: int, port: int, ip: string, toPort: int}> $forwards проброс портов */
    public function __construct(private readonly IpNode $router, public readonly Port $outside, array $forwards)
    {
        foreach ($forwards as $forward) {
            $this->byOutside["{$forward['protocol']}|{$forward['port']}"] = ['ip' => $forward['ip'], 'port' => $forward['toPort'], 'expires' => INF];
            $this->byInside["{$forward['protocol']}|{$forward['ip']}|{$forward['toPort']}"] = $forward['port'];
        }
    }

    public function describe(): string
    {
        $forwards = [];
        foreach ($this->byOutside as $key => $entry) {
            if ($entry['expires'] === INF) {
                [$protocol, $port] = explode('|', $key);
                $forwards[] = self::name((int) $protocol) . " $port → {$entry['ip']}:{$entry['port']}";
            }
        }

        return "NAT: внутренние сети выходят с адреса {$this->outside->ip}" . ($forwards === [] ? '' : '; проброс портов: ' . implode(', ', $forwards));
    }

    /** Пакет уходит во внешний порт: подмена источника. */
    public function outbound(Ipv4 $packet): Ipv4
    {
        if ($packet->src === $this->outside->ip || !in_array($packet->protocol, [Ipv4::TCP, Ipv4::UDP, Ipv4::ICMP], true)) {
            return $packet;
        }
        $id = self::identifier($packet, source: true);
        if ($id === null) {
            return $packet; // ICMP-ошибки изнутри наружу не транслируем
        }
        $insideKey = "{$packet->protocol}|{$packet->src}|$id";
        $port = $this->byInside[$insideKey] ?? null;
        $now = $this->router->sim->now();
        if ($port === null || ($this->byOutside["{$packet->protocol}|$port"]['expires'] ?? 0) < $now) {
            $port = $this->allocate($packet->protocol, $id, $now);
            if ($port === null) {
                return $packet;
            }
            $this->byInside[$insideKey] = $port;
            $this->router->log(sprintf('NAT: %s %s:%d → %s:%d', self::name($packet->protocol), $packet->src, $id, $this->outside->ip, $port));
        }
        $entry = &$this->byOutside["{$packet->protocol}|$port"];
        $entry = ['ip' => $packet->src, 'port' => $id, 'expires' => max($entry['expires'] ?? 0, $now + self::TIMEOUT[$packet->protocol])];

        return self::rewrite($packet, $this->outside->ip, $packet->dst, $port, source: true);
    }

    /** Пакет пришёл на внешний адрес: найти внутреннего получателя; без записи — пакет самому маршрутизатору. */
    public function inbound(Ipv4 $packet): Ipv4
    {
        if ($packet->dst !== $this->outside->ip) {
            return $packet;
        }
        if ($packet->protocol === Ipv4::ICMP) {
            $icmp = Icmp::decode($packet->payload);
            if ($icmp->isError()) {
                return $this->inboundError($packet, $icmp);
            }
        }
        $id = self::identifier($packet, source: false);
        $entry = $id === null ? null : $this->byOutside["{$packet->protocol}|$id"] ?? null;
        if ($entry === null || $entry['expires'] < $this->router->sim->now()) {
            return $packet;
        }
        if ($entry['expires'] !== INF) {
            $this->byOutside["{$packet->protocol}|$id"]['expires'] = $this->router->sim->now() + self::TIMEOUT[$packet->protocol];
        }

        return self::rewrite($packet, $packet->src, $entry['ip'], $entry['port'], source: false);
    }

    /** ICMP-ошибка о нашем транслированном пакете: исправляем и получателя, и цитату. */
    private function inboundError(Ipv4 $packet, Icmp $icmp): Ipv4
    {
        $quoted = Ipv4::decode($icmp->data);
        $id = self::identifier($quoted, source: true);
        $entry = $id === null ? null : $this->byOutside["{$quoted->protocol}|$id"] ?? null;
        if ($quoted->src !== $this->outside->ip || $entry === null) {
            return $packet;
        }
        // цитата: адрес и порт источника обратно на внутренние, контрольная сумма заголовка заново
        $header = substr($icmp->data, 0, 20);
        $header = substr_replace($header, inet_pton($entry['ip']), 12, 4);
        $header = substr_replace(substr_replace($header, "\0\0", 10, 2), pack('n', Checksum::compute(substr_replace($header, "\0\0", 10, 2))), 10, 2);
        $body = substr($icmp->data, 20);
        if (strlen($body) >= 2) {
            $offset = $quoted->protocol === Ipv4::ICMP ? 4 : 0;
            $body = substr_replace($body, pack('n', $entry['port']), $offset, 2);
        }
        $message = (new Icmp($icmp->type, $icmp->code, $icmp->rest, $header . $body))->encode();

        return new Ipv4($packet->src, $entry['ip'], Ipv4::ICMP, $message, $packet->ttl, $packet->id);
    }

    private function allocate(int $protocol, int $preferred, float $now): ?int
    {
        $free = fn(int $port) => ($this->byOutside["$protocol|$port"]['expires'] ?? 0) < $now;
        if ($preferred >= self::DYNAMIC_PORTS[0] && $free($preferred)) {
            return $preferred;
        }
        for ($i = 0; $i < self::DYNAMIC_PORTS[1] - self::DYNAMIC_PORTS[0]; $i++) {
            $port = $this->nextPort;
            $this->nextPort = $port >= self::DYNAMIC_PORTS[1] ? self::DYNAMIC_PORTS[0] : $port + 1;
            if ($free($port)) {
                return $port;
            }
        }

        return null;
    }

    /** Порт источника или получателя; у ICMP echo — идентификатор. null — транслировать нечего. */
    private static function identifier(Ipv4 $packet, bool $source): ?int
    {
        if ($packet->protocol === Ipv4::ICMP) {
            if (strlen($packet->payload) < 8 || !in_array(ord($packet->payload[0]), [Icmp::ECHO_REQUEST, Icmp::ECHO_REPLY], true)) {
                return null;
            }

            return unpack('n', $packet->payload, 4)[1];
        }
        if (strlen($packet->payload) < 4) {
            return null;
        }

        return unpack('n', $packet->payload, $source ? 0 : 2)[1];
    }

    /** Новые адреса и порт (источника или получателя) с пересчётом контрольных сумм. */
    private static function rewrite(Ipv4 $packet, string $src, string $dst, int $port, bool $source): Ipv4
    {
        $payload = $packet->payload;
        if ($packet->protocol === Ipv4::ICMP) {
            $payload = substr_replace(substr_replace($payload, pack('n', $port), 4, 2), "\0\0", 2, 2);
            $payload = substr_replace($payload, pack('n', Checksum::compute($payload)), 2, 2);
        } else {
            $payload = substr_replace($payload, pack('n', $port), $source ? 0 : 2, 2);
            $at = $packet->protocol === Ipv4::TCP ? 16 : 6;
            $payload = substr_replace($payload, "\0\0", $at, 2);
            $sum = Checksum::compute(Checksum::pseudoHeader($src, $dst, $packet->protocol, strlen($payload)) . $payload);
            $payload = substr_replace($payload, pack('n', $packet->protocol === Ipv4::UDP && $sum === 0 ? 0xFFFF : $sum), $at, 2);
        }

        return new Ipv4($src, $dst, $packet->protocol, $payload, $packet->ttl, $packet->id, $packet->dontFragment);
    }

    private static function name(int $protocol): string
    {
        return match ($protocol) {
            Ipv4::TCP => 'TCP',
            Ipv4::UDP => 'UDP',
            default => 'ICMP',
        };
    }
}
