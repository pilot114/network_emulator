<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Dns;

/**
 * Авторитетный DNS-сервер на UDP/53.
 *
 * Плоский режим (зона не задана): знает короткие имена всех узлов сети и отвечает на всё.
 * Иерархический режим: отвечает за свою зону («.» — корень, «example», «corp.example»):
 * адресами своих узлов, отсылкой (NS и glue-адрес) к серверам вложенных зон, NXDOMAIN — если
 * такого имени в зоне нет. Ответы авторитетные (флаг AA), рекурсии сервер не делает.
 */
final class DnsServer
{
    public const TTL = 300;
    /** NS-записи живут дольше адресов: делегирование меняется редко. */
    public const NS_TTL = 3600;
    private const REFUSED = 5;

    /**
     * @param ?string $zone своя зона без завершающей точки ('' — корень); null — плоский режим
     * @param array<string, array{A?: string, AAAA?: string}> $records имя → адреса
     * @param array<string, list<array{ns: string, address: string}>> $delegations вложенная зона → её серверы
     * @param ?\Closure(string $name, string $client): ?string $geo адрес ближайшего к клиенту узла для geo-записей
     */
    public static function install(IpNode $node, ?string $zone, array $records, array $delegations = [], ?\Closure $geo = null): void
    {
        $node->udpBind(53, static function (string $src, int $srcPort, string $payload, $port = null, $packet = null) use ($node, $zone, $records, $delegations, $geo): void {
            $query = Dns::decode($payload);
            if ($query->response) {
                return;
            }
            $name = strtolower(rtrim($query->name, '.'));
            $nearest = $geo === null || $query->type !== Dns::TYPE_A ? null : $geo($name, $src);
            $answer = $nearest !== null
                ? new Dns($query->id, true, $query->name, $query->type, Dns::NOERROR, [['name' => $query->name, 'type' => Dns::TYPE_A, 'ttl' => 30, 'data' => $nearest]], recursionDesired: $query->recursionDesired, authoritative: true)
                : self::answer($query, $name, $zone, $records, $delegations);
            if ($nearest !== null) {
                $node->log("DNS: $name для $src → $nearest (ближайший узел)");
            }
            // ответ — с того адреса, на который пришёл запрос (важно для anycast)
            $node->udpSend(53, $src, $srcPort, $answer->encode(), from: $packet?->dst);
        });
    }

    /**
     * @param array<string, array{A?: string, AAAA?: string}> $records
     * @param array<string, list<array{ns: string, address: string}>> $delegations
     */
    private static function answer(Dns $query, string $name, ?string $zone, array $records, array $delegations): Dns
    {
        $reply = static fn(int $rcode, array $answers = [], array $authority = [], array $additional = [], bool $aa = true) => new Dns(
            $query->id, true, $query->name, $query->type, $rcode, $answers, $authority, $additional, $query->recursionDesired, $aa,
        );
        if (isset($records[$name])) {
            $address = $records[$name][$query->typeName()] ?? null;

            return $reply(Dns::NOERROR, $address === null ? [] : [['name' => $query->name, 'type' => $query->type, 'ttl' => self::TTL, 'data' => $address]]);
        }
        $cut = null;
        foreach (array_keys($delegations) as $child) {
            if (($name === $child || str_ends_with($name, ".$child")) && ($cut === null || strlen($child) > strlen($cut))) {
                $cut = $child;
            }
        }
        if ($cut !== null) {
            $servers = $delegations[$cut];
            $authority = array_map(static fn(array $s) => ['name' => $cut, 'type' => Dns::TYPE_NS, 'ttl' => self::NS_TTL, 'data' => $s['ns']], $servers);
            $glue = array_map(static fn(array $s) => ['name' => $s['ns'], 'type' => Dns::TYPE_A, 'ttl' => self::NS_TTL, 'data' => $s['address']], $servers);

            return $reply(Dns::NOERROR, [], $authority, $glue, aa: false); // отсылка: ответ не авторитетный
        }
        $inZone = $zone === null || $zone === '' || $name === $zone || str_ends_with($name, ".$zone");

        return $reply($inZone ? Dns::NXDOMAIN : self::REFUSED);
    }
}
