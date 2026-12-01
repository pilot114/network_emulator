<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Arp;
use Oleg\NetworkEmulator\Proto\Dhcp;
use Oleg\NetworkEmulator\Proto\Ethernet;
use Oleg\NetworkEmulator\Proto\Ipv4;
use Oleg\NetworkEmulator\Proto\Mac;
use Oleg\NetworkEmulator\Proto\Udp;

/**
 * DHCP snooping и Dynamic ARP Inspection на коммутаторе.
 *
 * Порты делятся на доверенные (к настоящему DHCP-серверу, ретранслятору, маршрутизатору) и
 * остальные. Ответы DHCP-сервера (OFFER, ACK, NAK) с недоверенного порта отбрасываются — так
 * чужой сервер в сети пользователей не может раздавать адреса. Из ACK, пришедших через доверенный
 * порт, коммутатор строит таблицу привязок «IP — MAC — порт клиента» на время аренды.
 *
 * С проверкой ARP (arp_inspection) коммутатор сверяет каждый ARP с недоверенного порта с этой
 * таблицей: отправитель должен быть тем, кому сервер выдал адрес, и сидеть на том же порту.
 * Ложный ARP-ответ от чужого имени отбрасывается и не доходит до жертвы.
 */
final class DhcpSnooping
{
    /** @var array<int, Port> доверенные порты по spl_object_id */
    private array $trusted = [];
    /** @var array<string, array{mac: string, port: Port, expires: float}> IP → привязка */
    private array $bindings = [];
    /** @var array<string, Port> MAC клиента → порт, откуда пришёл его запрос DHCP */
    private array $clients = [];
    private readonly LogThrottle $journal;

    /** @param list<Port> $trusted */
    public function __construct(private readonly EthSwitch $switch, array $trusted, public readonly bool $arpInspection)
    {
        foreach ($trusted as $port) {
            $this->trusted[spl_object_id($port)] = $port;
        }
        $this->journal = new LogThrottle($switch);
    }

    public function describe(): string
    {
        $names = array_map(static fn(Port $port) => $port->link->other($port)->node->name, array_values($this->trusted));

        return 'DHCP snooping' . ($this->arpInspection ? ' и проверка ARP' : '') . ', доверенные порты: ' . ($names === [] ? 'нет' : implode(', ', $names));
    }

    /** Кадр (без тега VLAN) пропускается дальше; false — отброшен защитой. */
    public function admit(Port $port, string $frame): bool
    {
        if (strlen($frame) < 14) {
            return true;
        }
        $trusted = isset($this->trusted[spl_object_id($port)]);
        $type = unpack('n', $frame, 12)[1];
        if ($type === Ethernet::ARP) {
            return $trusted || !$this->arpInspection || $this->checkArp($port, Arp::decode(substr($frame, 14)));
        }
        if ($type !== Ethernet::IPV4) {
            return true;
        }
        $packet = Ipv4::decode(substr($frame, 14));
        if ($packet->protocol !== Ipv4::UDP || $packet->offset > 0 || strlen($packet->payload) < 8) {
            return true;
        }
        $udp = Udp::decode($packet->payload);
        if ($udp->srcPort === Dhcp::CLIENT_PORT && $udp->dstPort === Dhcp::SERVER_PORT) {
            if (!$trusted) {
                $this->clients[Dhcp::decode($udp->payload)->mac] = $port; // откуда клиент спрашивает адрес
            }

            return true;
        }
        if ($udp->srcPort !== Dhcp::SERVER_PORT || $udp->dstPort !== Dhcp::CLIENT_PORT) {
            return true;
        }
        $reply = Dhcp::decode($udp->payload);
        if (!$trusted) {
            $this->journal->log('dhcp', fn() => sprintf(
                'DHCP snooping: %s от %s с недоверенного порта %s (%s) отброшен',
                $reply->typeName(),
                $packet->src,
                $port->name,
                $port->link->other($port)->node->name,
            ));

            return false;
        }
        $this->learn($reply);

        return true;
    }

    private function learn(Dhcp $reply): void
    {
        $port = $this->clients[$reply->mac] ?? null;
        if ($reply->type === Dhcp::NAK) {
            $this->bindings = array_filter($this->bindings, static fn(array $b) => $b['mac'] !== $reply->mac);

            return;
        }
        if ($reply->type !== Dhcp::ACK || $port === null) {
            return;
        }
        $known = isset($this->bindings[$reply->yourIp]) && $this->bindings[$reply->yourIp]['mac'] === $reply->mac;
        $this->bindings[$reply->yourIp] = ['mac' => $reply->mac, 'port' => $port, 'expires' => $this->switch->sim->now() + ($reply->lease ?? 3600)];
        if (!$known) {
            $this->switch->log(sprintf('DHCP snooping: привязка %s — %s, порт %s', $reply->yourIp, Mac::format($reply->mac), $port->name));
        }
    }

    private function checkArp(Port $port, Arp $arp): bool
    {
        $binding = $this->bindings[$arp->senderIp] ?? null;
        if ($binding !== null && $binding['expires'] > $this->switch->sim->now() && $binding['mac'] === $arp->senderMac && $binding['port'] === $port) {
            return true;
        }
        $this->journal->log("arp|{$port->name}", fn() => sprintf(
            'проверка ARP: с порта %s (%s) отброшен ARP «%s это %s» — %s',
            $port->name,
            $port->link->other($port)->node->name,
            $arp->senderIp,
            Mac::format($arp->senderMac),
            $binding === null ? 'адрес никому не выдан по DHCP' : 'по DHCP адрес выдан ' . Mac::format($binding['mac']) . " на порту {$binding['port']->name}",
        ));

        return false;
    }

    /** Выключение коммутатора: таблица привязок теряется. */
    public function reset(): void
    {
        $this->bindings = $this->clients = [];
    }
}
