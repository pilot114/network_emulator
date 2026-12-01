<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Proto\Dhcp;
use Oleg\NetworkEmulator\Proto\Ip;

/**
 * DHCP-сервер на UDP 67: выдаёт адреса из пулов. Пул выбирается по адресу ретранслятора (giaddr),
 * при продлении — по адресу клиента, а если запрос пришёл напрямую — по подсети порта сервера.
 * Клиент, уже имевший аренду, получает прежний адрес.
 *
 * @phpstan-type Pool array{network: int, prefix: int, first: int, last: int, gateway: string, dns: ?string, lease: int}
 */
final class DhcpServer
{
    /** @var array<string, array{ip: string, expires: float}> MAC → аренда */
    private array $leases = [];
    /** @var array<string, string> MAC → предложенный адрес */
    private array $offers = [];

    /** @param list<Pool> $pools */
    public static function install(IpNode $node, array $pools): void
    {
        $server = new self($node, $pools);
        $node->udpBind(Dhcp::SERVER_PORT, $server->receive(...));
    }

    /** @param list<Pool> $pools */
    private function __construct(private readonly IpNode $node, private readonly array $pools)
    {
    }

    private function receive(string $src, int $srcPort, string $payload, ?Port $port): void
    {
        $message = Dhcp::decode($payload);
        if ($message->isReply() || $port === null) {
            return;
        }
        // пул — по ретранслятору, при продлении — по адресу клиента, иначе по подсети, откуда пришёл запрос
        $pool = $this->pool(match (true) {
            $message->relay !== '0.0.0.0' => $message->relay,
            $message->clientIp !== '0.0.0.0' => $message->clientIp,
            default => $port->ip,
        });
        if ($pool === null) {
            return; // не наша подсеть
        }
        $mac = bin2hex($message->mac);
        if ($message->type === Dhcp::DISCOVER) {
            $ip = $this->choose($pool, $mac);
            if ($ip === null) {
                $this->node->log("DHCP: пул " . long2ip($pool['network']) . "/{$pool['prefix']} исчерпан");

                return;
            }
            $this->offers[$mac] = $ip;
            $this->reply($port, $message, Dhcp::OFFER, $ip, $pool);
        } elseif ($message->type === Dhcp::REQUEST) {
            if ($message->server !== null && $message->server !== $port->ip) {
                unset($this->offers[$mac]); // клиент выбрал другой сервер

                return;
            }
            $ip = $message->requested ?? $message->clientIp;
            $owner = $this->owner($ip);
            if (!Ip::inSubnet($ip, $pool['network'], $pool['prefix']) || ($owner !== null && $owner !== $mac)) {
                $this->reply($port, $message, Dhcp::NAK, '0.0.0.0', $pool);

                return;
            }
            $renewal = isset($this->leases[$mac]) && $this->leases[$mac]['ip'] === $ip;
            $this->leases[$mac] = ['ip' => $ip, 'expires' => $this->node->sim->now() + $pool['lease']];
            unset($this->offers[$mac]);
            $this->reply($port, $message, Dhcp::ACK, $ip, $pool);
            if (!$renewal) {
                $this->node->log(sprintf('DHCP: %s/%d выдан %s (%s) на %d с', $ip, $pool['prefix'], $message->hostname ?? 'клиенту', implode(':', str_split($mac, 2)), $pool['lease']));
            }
        }
    }

    /** @param Pool $pool */
    private function reply(Port $port, Dhcp $request, int $type, string $ip, array $pool): void
    {
        $answer = new Dhcp(
            $type, $request->xid, $request->mac, '0.0.0.0', $ip, $request->relay, 0, null, $port->ip,
            $type === Dhcp::NAK ? null : $pool['prefix'], $type === Dhcp::NAK ? null : $pool['gateway'],
            $type === Dhcp::NAK ? null : $pool['dns'], $type === Dhcp::NAK ? null : $pool['lease'],
        );
        if ($request->relay !== '0.0.0.0') {
            $this->node->udpSend(Dhcp::SERVER_PORT, $request->relay, Dhcp::SERVER_PORT, $answer->encode());
        } elseif ($request->clientIp !== '0.0.0.0') {
            $this->node->udpSend(Dhcp::SERVER_PORT, $request->clientIp, Dhcp::CLIENT_PORT, $answer->encode()); // продление
        } else {
            $this->node->udpSendOn($port, Dhcp::SERVER_PORT, Ip::BROADCAST, Dhcp::CLIENT_PORT, $answer->encode(), 64);
        }
    }

    /** @return ?Pool */
    private function pool(?string $address): ?array
    {
        foreach ($address === null ? [] : $this->pools as $pool) {
            if (Ip::inSubnet($address, $pool['network'], $pool['prefix'])) {
                return $pool;
            }
        }

        return null;
    }

    /** @param Pool $pool */
    private function choose(array $pool, string $mac): ?string
    {
        $previous = $this->leases[$mac]['ip'] ?? $this->offers[$mac] ?? null;
        if ($previous !== null && Ip::inSubnet($previous, $pool['network'], $pool['prefix'])) {
            return $previous;
        }
        for ($address = $pool['first']; $address <= $pool['last']; $address++) {
            if ($this->owner(long2ip($address)) === null) {
                return long2ip($address);
            }
        }

        return null;
    }

    /** MAC клиента, которому адрес выдан или предложен. */
    private function owner(string $ip): ?string
    {
        $now = $this->node->sim->now();
        foreach ($this->leases as $mac => $lease) {
            if ($lease['ip'] === $ip && $lease['expires'] > $now) {
                return (string) $mac;
            }
        }
        $offered = array_search($ip, $this->offers, true);

        return $offered === false ? null : (string) $offered;
    }
}
