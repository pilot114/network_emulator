<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Proto\Ethernet;

/** Сетевой интерфейс узла: конец ровно одного канала. */
final class Port
{
    public Link $link;
    /** @var list<array{address: string, prefix: int}> глобальные IPv6-адреса (статические и SLAAC) */
    public array $ip6 = [];
    /** Link-local адрес fe80::/64 (EUI-64 из MAC), если на порту включён IPv6. */
    public ?string $linkLocal = null;
    /** Подинтерфейс VLAN (router-on-a-stick): физический порт и номер VLAN; кадры уходят с тегом 802.1Q. */
    public ?Port $parent = null;
    public ?int $vlan = null;

    public function __construct(
        public readonly Node $node,
        public readonly string $name,
        public readonly string $mac,
        public ?string $ip,
        public ?int $prefix,
    ) {
    }

    public function send(string $frame): void
    {
        if ($this->parent !== null) {
            $this->parent->send(Ethernet::tag($frame, $this->vlan));

            return;
        }
        $this->link->transmit($this, $frame);
    }

    public function cidr(): ?string
    {
        return $this->ip === null ? null : "{$this->ip}/{$this->prefix}";
    }
}
