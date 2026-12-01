<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Icmp;
use Oleg\NetworkEmulator\Proto\Icmp6;
use Oleg\NetworkEmulator\Proto\Ip;
use Oleg\NetworkEmulator\Proto\Ip6;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Ipv6;

/**
 * Межсетевой экран маршрутизатора для пересылаемых пакетов (цепочка FORWARD), IPv4 и IPv6.
 *
 * Правила проверяются по порядку, срабатывает первое подходящее; если ни одно не подошло —
 * действует политика по умолчанию. Действия: accept, drop (молча), reject (TCP RST или ICMP
 * «administratively prohibited»). Отслеживание соединений: каждый пропущенный пакет заводит
 * или продлевает запись о разговоре, и условие state: established пропускает пакеты известных
 * разговоров в обе стороны, а также ICMP-ошибки о них (related) — так строится stateful-фильтр
 * «изнутри можно всё, снаружи — только ответы».
 *
 * Условие limit — ограничение частоты по адресу отправителя (как hashlimit в iptables): правило
 * срабатывает на пакеты сверх N в секунду с одного адреса, а первые N в секунду проходят к
 * следующим правилам. Перед правилами, разрешающими сервисы, оно отсекает сканирование портов
 * и лавину новых соединений, не мешая обычному клиенту.
 *
 * @phpstan-type Rule array{action: string, protocol: ?string, src: ?array{0: string, 1: int}, dst: ?array{0: string, 1: int}, port: ?int, icmp: ?string, in: ?Port, out: ?Port, state: ?string, limit: ?int, text: string}
 */
final class Firewall
{
    public const ACTIONS = ['accept', 'drop', 'reject'];
    public const PROTOCOLS = ['tcp', 'udp', 'icmp'];
    public const ICMP_TYPES = ['echo-request', 'echo-reply', 'unreachable', 'time-exceeded', 'packet-too-big'];
    public const STATES = ['new', 'established'];
    private const TIMEOUT = 300.0;

    /** @var array<string, float> разговор → когда запись истекает */
    private array $flows = [];
    /** @var array<string, array{tokens: float, at: float}> «правило|адрес» → корзина токенов условия limit */
    private array $buckets = [];
    private readonly LogThrottle $journal;

    /** @param list<Rule> $rules */
    public function __construct(private readonly IpNode $router, private readonly array $rules, public readonly string $default)
    {
        $this->journal = new LogThrottle($router);
    }

    public function describe(): string
    {
        return 'межсетевой экран: ' . implode('; ', array_column($this->rules, 'text')) . "; иначе {$this->default}";
    }

    /** @return string accept, drop или reject */
    public function check(Ipv4|Ipv6 $packet, Port $in, Port $out): string
    {
        $now = $this->router->sim->now();
        $flow = self::flow($packet);
        $established = ($flow !== null && ($this->flows[$flow] ?? 0) >= $now) || $this->related($packet, $now);
        $action = $this->default;
        $matched = null;
        foreach ($this->rules as $index => $rule) {
            if ($this->matches($rule, $packet, $in, $out, $established) && ($rule['limit'] === null || $this->overLimit($index, $rule['limit'], $packet->src, $now))) {
                [$action, $matched] = [$rule['action'], $index];
                break;
            }
        }
        if ($action === 'accept') {
            if ($flow !== null) {
                $this->flows[$flow] = $now + self::TIMEOUT;
            }

            return $action;
        }
        $this->log($matched, $action, $packet);

        return $action;
    }

    /** @param Rule $rule */
    private function matches(array $rule, Ipv4|Ipv6 $packet, Port $in, Port $out, bool $established): bool
    {
        $v6 = $packet instanceof Ipv6;
        $icmpProtocol = $v6 ? Ipv6::ICMP : Ipv4::ICMP;
        $protocol = match ($rule['protocol']) {
            null => null,
            'tcp' => Ipv4::TCP,
            'udp' => Ipv4::UDP,
            'icmp' => $icmpProtocol,
        };

        return ($protocol === null || $packet->protocol === $protocol)
            && ($rule['in'] === null || $rule['in'] === $in)
            && ($rule['out'] === null || $rule['out'] === $out)
            && ($rule['state'] === null || ($rule['state'] === 'established') === $established)
            && ($rule['src'] === null || self::inPrefix($packet->src, $rule['src']))
            && ($rule['dst'] === null || self::inPrefix($packet->dst, $rule['dst']))
            && ($rule['port'] === null || (in_array($packet->protocol, [Ipv4::TCP, Ipv4::UDP], true) && strlen($packet->payload) >= 4 && unpack('n', $packet->payload, 2)[1] === $rule['port']))
            && ($rule['icmp'] === null || ($packet->protocol === $icmpProtocol && self::icmpType($packet) === $rule['icmp']));
    }

    /**
     * Корзина токенов на адрес отправителя: N токенов, пополнение N в секунду. Пакет, которому
     * токена не хватило, превышает предел — и правило срабатывает.
     */
    private function overLimit(int $rule, int $limit, string $source, float $now): bool
    {
        $key = "$rule|$source";
        $bucket = $this->buckets[$key] ?? ['tokens' => (float) $limit, 'at' => $now];
        $tokens = min((float) $limit, $bucket['tokens'] + ($now - $bucket['at']) * $limit);
        $over = $tokens < 1.0;
        $this->buckets[$key] = ['tokens' => $over ? $tokens : $tokens - 1.0, 'at' => $now];

        return $over;
    }

    /** ICMP-ошибка о пакете известного разговора. */
    private function related(Ipv4|Ipv6 $packet, float $now): bool
    {
        $icmp = match (true) {
            $packet instanceof Ipv4 && $packet->protocol === Ipv4::ICMP => Icmp::decode($packet->payload),
            $packet instanceof Ipv6 && $packet->protocol === Ipv6::ICMP => Icmp6::decode($packet->payload),
            default => null,
        };
        if ($icmp === null || !$icmp->isError()) {
            return false;
        }
        $flow = self::flow($icmp->original());

        return $flow !== null && ($this->flows[$flow] ?? 0) >= $now;
    }

    /** Ключ разговора, одинаковый в обе стороны; null — ICMP-ошибки и прочее без разговора. */
    private static function flow(Ipv4|Ipv6 $packet): ?string
    {
        $ends = [$packet->src, $packet->dst];
        if (in_array($packet->protocol, [Ipv4::TCP, Ipv4::UDP], true) && strlen($packet->payload) >= 4) {
            ['src' => $sp, 'dst' => $dp] = unpack('nsrc/ndst', $packet->payload);
            $ends = ["{$packet->src}:$sp", "{$packet->dst}:$dp"];
        } elseif (in_array(self::icmpType($packet), ['echo-request', 'echo-reply'], true)) {
            $ends[] = 'id' . unpack('n', $packet->payload, 4)[1];
        } else {
            return null;
        }
        sort($ends);

        return "{$packet->protocol}|" . implode('|', $ends);
    }

    private static function icmpType(Ipv4|Ipv6 $packet): ?string
    {
        if (strlen($packet->payload) < 8) {
            return null;
        }
        $type = ord($packet->payload[0]);
        $code = ord($packet->payload[1]);
        if ($packet instanceof Ipv6) {
            return $packet->protocol !== Ipv6::ICMP ? null : match ($type) {
                Icmp6::ECHO_REQUEST => 'echo-request',
                Icmp6::ECHO_REPLY => 'echo-reply',
                Icmp6::UNREACHABLE => 'unreachable',
                Icmp6::TIME_EXCEEDED => 'time-exceeded',
                Icmp6::PACKET_TOO_BIG => 'packet-too-big',
                default => null,
            };
        }

        return $packet->protocol !== Ipv4::ICMP ? null : match (true) {
            $type === Icmp::ECHO_REQUEST => 'echo-request',
            $type === Icmp::ECHO_REPLY => 'echo-reply',
            $type === Icmp::UNREACHABLE && $code === Icmp::FRAGMENTATION_NEEDED => 'packet-too-big',
            $type === Icmp::UNREACHABLE => 'unreachable',
            $type === Icmp::TIME_EXCEEDED => 'time-exceeded',
            default => null,
        };
    }

    /** @param array{0: string, 1: int} $prefix */
    private static function inPrefix(string $address, array $prefix): bool
    {
        [$network, $length] = $prefix;
        if (Ip6::is($address) !== Ip6::is($network)) {
            return false;
        }

        return Ip6::is($address) ? Ip6::inSubnet($address, Ip6::network($network, $length), $length) : Ip::inSubnet($address, Ip::network($network, $length), $length);
    }

    /** Журнал отбрасываний: по каждому правилу не чаще раза в секунду, с числом пропущенных. */
    private function log(?int $rule, string $action, Ipv4|Ipv6 $packet): void
    {
        $this->journal->log((string) ($rule ?? -1), function () use ($rule, $action, $packet): string {
            $reason = $rule === null ? "политика по умолчанию: {$this->default}" : 'правило ' . ($rule + 1) . ": {$this->rules[$rule]['text']}";
            $kind = self::icmpType($packet) ?? match ($packet->protocol) {
                Ipv4::TCP => 'TCP',
                Ipv4::UDP => 'UDP',
                default => "протокол {$packet->protocol}",
            };

            return "межсетевой экран: $action $kind {$packet->src} → {$packet->dst} ($reason)";
        });
    }
}
