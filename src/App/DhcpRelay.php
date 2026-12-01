<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Proto\Dhcp;
use Oleg\NetworkEmulator\Proto\Ip;

/**
 * Ретранслятор DHCP на маршрутизаторе (ip helper-address): широковещательный запрос клиента
 * пересылается серверу адресно, с адресом принявшего порта в giaddr — по нему сервер выбирает пул.
 * Ответ сервера рассылается в сеть клиента широковещательно.
 */
final class DhcpRelay
{
    public static function install(IpNode $router, string $server): void
    {
        $router->udpBind(Dhcp::SERVER_PORT, static function (string $src, int $srcPort, string $payload, ?Port $port) use ($router, $server): void {
            $message = Dhcp::decode($payload);
            if (!$message->isReply()) {
                if ($port !== null && $port->ip !== null && $message->hops < 4) {
                    $router->udpSend(Dhcp::SERVER_PORT, $server, Dhcp::SERVER_PORT, $message->relayed($port->ip)->encode());
                }

                return;
            }
            foreach ($router->ports as $out) {
                if ($out->ip === $message->relay) {
                    $router->udpSendOn($out, Dhcp::SERVER_PORT, Ip::BROADCAST, Dhcp::CLIENT_PORT, $payload, 64);
                }
            }
        });
    }
}
