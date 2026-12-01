<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Dns;
use Oleg\NetworkEmulator\Proto\Ip;
use Oleg\NetworkEmulator\Proto\Ip6;

/**
 * Stub-резолвер: запрос записи A или AAAA к DNS-серверу узла по UDP с повторами. Запрос уходит
 * со случайного порта; ответ принимается только от своего DNS-сервера и только на свой вопрос.
 */
final class DnsClient
{
    private const TIMEOUT = 2.0;
    private const ATTEMPTS = 3;

    private readonly int $port;
    private readonly int $id;
    private int $attempt = 0;
    private bool $done = false;

    /**
     * @param \Closure(?string $address, ?string $error): void $callback
     * @param int $type Dns::TYPE_A или Dns::TYPE_AAAA
     */
    public static function resolve(IpNode $node, string $name, \Closure $callback, int $type = Dns::TYPE_A): void
    {
        if (Ip::isValid($name) || Ip6::isValid($name)) {
            $callback($name, null);
        } elseif ($node->dnsServer === null) {
            $callback(null, 'DNS-сервер не настроен');
        } else {
            // короткое имя дополняется доменом узла (search domain)
            $fqdn = $node->domain !== null && !str_contains($name, '.') ? "$name.{$node->domain}" : $name;
            (new self($node, $fqdn, $callback, $type))->query();
        }
    }

    private function __construct(
        private readonly IpNode $node,
        private readonly string $name,
        private readonly \Closure $callback,
        private readonly int $type,
    ) {
        $this->port = $node->randomUdpPort();
        $this->id = $node->sim->rng->getInt(0, 0xFFFF);
        $node->udpBind($this->port, $this->receive(...));
    }

    private function query(): void
    {
        if ($this->done) {
            return;
        }
        if (++$this->attempt > self::ATTEMPTS) {
            $this->finish(null, 'DNS-сервер не отвечает');

            return;
        }
        $query = new Dns($this->id, false, $this->name, type: $this->type);
        if (!$this->node->udpSend($this->port, $this->node->dnsServer, 53, $query->encode())) {
            $this->finish(null, 'нет маршрута до DNS-сервера');

            return;
        }
        $this->node->sim->after(self::TIMEOUT, $this->query(...));
    }

    private function receive(string $src, int $srcPort, string $payload): void
    {
        $answer = Dns::decode($payload);
        if (!$answer->response || $answer->id !== $this->id || $src !== $this->node->dnsServer || $srcPort !== 53
            || strcasecmp(rtrim($answer->name, '.'), $this->name) !== 0 || $answer->type !== $this->type) {
            return;
        }
        if ($answer->addressFor($this->name) === null) {
            $this->finish(null, match ($answer->rcode) {
                Dns::NXDOMAIN => "имя «{$this->name}» не найдено (NXDOMAIN)",
                Dns::NOERROR => "у «{$this->name}» нет записи {$answer->typeName()}",
                default => "DNS-сервер не смог разрешить «{$this->name}» (код {$answer->rcode})",
            });
        } else {
            $this->finish($answer->addressFor($this->name), null);
        }
    }

    private function finish(?string $address, ?string $error): void
    {
        if ($this->done) {
            return;
        }
        $this->done = true;
        $this->node->udpClose($this->port);
        ($this->callback)($address, $error);
    }
}
