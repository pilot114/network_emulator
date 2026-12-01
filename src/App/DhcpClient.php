<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Net\Port;
use Oleg\NetworkEmulator\Proto\Dhcp;
use Oleg\NetworkEmulator\Proto\Ip;

/**
 * DHCP-клиент хоста: DISCOVER → OFFER → REQUEST → ACK при загрузке, затем продление аренды
 * в середине срока. Без ответа DISCOVER повторяется через 4, 8 и 16 с; если сервер так и
 * не ответил — хост остаётся без адреса. Истёкшая аренда снимает адрес и начинает всё сначала.
 */
final class DhcpClient
{
    private const RETRIES = [4.0, 8.0, 16.0];

    private string $state = 'INIT';
    private int $xid = 0;
    private int $attempt = 0;
    private int $epoch = 0;
    private ?string $server = null;
    private ?string $address = null;

    public static function install(IpNode $node): void
    {
        $client = new self($node, $node->ports[0]);
        $node->udpBind(Dhcp::CLIENT_PORT, $client->receive(...));
        $node->onBoot($client->start(...));
        $node->onReset($client->stop(...));
    }

    private function __construct(private readonly IpNode $node, private readonly Port $port)
    {
    }

    private function start(): void
    {
        $this->epoch++;
        $this->state = 'SELECTING';
        $this->attempt = 0;
        $this->xid = $this->node->sim->rng->getInt(1, 0x7FFFFFFF);
        $this->discover();
    }

    private function stop(): void
    {
        $this->epoch++;
        $this->state = 'INIT';
        $this->node->unconfigure($this->port);
    }

    private function discover(): void
    {
        $this->broadcast(new Dhcp(Dhcp::DISCOVER, $this->xid, $this->port->mac, hostname: $this->node->name));
        $epoch = $this->epoch;
        $attempt = $this->attempt;
        $this->node->sim->after(self::RETRIES[$attempt], function () use ($epoch, $attempt): void {
            if ($epoch !== $this->epoch || $this->state !== 'SELECTING' || $this->attempt !== $attempt) {
                return;
            }
            if (++$this->attempt >= count(self::RETRIES)) {
                $this->state = 'INIT';
                $this->node->log('DHCP: сервер не отвечает, адреса нет');

                return;
            }
            $this->discover();
        });
    }

    private function receive(string $src, int $srcPort, string $payload): void
    {
        $message = Dhcp::decode($payload);
        if (!$message->isReply() || $message->xid !== $this->xid || $message->mac !== $this->port->mac) {
            return;
        }
        if ($message->type === Dhcp::OFFER && $this->state === 'SELECTING') {
            $this->state = 'REQUESTING';
            $this->server = $message->server;
            $this->broadcast(new Dhcp(Dhcp::REQUEST, $this->xid, $this->port->mac, requested: $message->yourIp, server: $message->server, hostname: $this->node->name));
        } elseif ($message->type === Dhcp::ACK && in_array($this->state, ['REQUESTING', 'RENEWING'], true)) {
            $this->bound($message);
        } elseif ($message->type === Dhcp::NAK) {
            $this->node->log('DHCP: сервер отказал (NAK) — запрашиваем адрес заново');
            $this->node->unconfigure($this->port);
            $this->start();
        }
    }

    private function bound(Dhcp $ack): void
    {
        $renewal = $this->state === 'RENEWING';
        $this->state = 'BOUND';
        if (!$renewal) {
            $this->address = $ack->yourIp;
            $this->node->configure($this->port, $ack->yourIp, $ack->prefix ?? 24);
            if ($ack->router !== null) {
                $this->node->addRoute(0, 0, [['gateway' => $ack->router, 'port' => $this->port]]);
            }
            $this->node->dnsServer = $ack->dns ?? $this->node->dnsServer;
            $this->node->log(sprintf(
                'DHCP: адрес %s/%d, шлюз %s, DNS %s, аренда %d с',
                $ack->yourIp,
                $ack->prefix ?? 24,
                $ack->router ?? 'нет',
                $ack->dns ?? 'нет',
                $ack->lease ?? 0,
            ));
        }
        $lease = (float) ($ack->lease ?? 3600);
        $epoch = $this->epoch;
        $renewedAt = $this->node->sim->now();
        // продление и истечение аренды — фоновые таймеры: они не продлевают моделирование
        $this->node->sim->after($lease / 2, function () use ($epoch): void {
            if ($epoch === $this->epoch && $this->state === 'BOUND') {
                $this->state = 'RENEWING';
                $this->xid = $this->node->sim->rng->getInt(1, 0x7FFFFFFF);
                $this->node->udpSend(Dhcp::CLIENT_PORT, $this->server, Dhcp::SERVER_PORT, (new Dhcp(Dhcp::REQUEST, $this->xid, $this->port->mac, $this->address))->encode());
            }
        }, background: true);
        $this->node->sim->after($lease, function () use ($epoch, $renewedAt): void {
            if ($epoch === $this->epoch && $this->state === 'RENEWING') {
                $this->node->log("DHCP: аренда {$this->address} истекла");
                $this->node->unconfigure($this->port);
                $this->start();
            }
        }, background: true);
    }

    private function broadcast(Dhcp $message): void
    {
        $this->node->udpSendOn($this->port, Dhcp::CLIENT_PORT, Ip::BROADCAST, Dhcp::SERVER_PORT, $message->encode(), 64);
    }
}
