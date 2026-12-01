<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Quic;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Quic;

/**
 * Приём соединений QUIC на UDP-порту: первый пакет Initial с незнакомым идентификатором создаёт
 * соединение, дальше датаграммы находят своё соединение по Destination Connection ID.
 */
final class QuicServer
{
    /** @var array<string, QuicConnection> идентификатор соединения → соединение */
    private array $connections = [];

    /** @param \Closure(QuicConnection): void $onConnection */
    public static function listen(IpNode $node, int $port, \Closure $onConnection): void
    {
        $server = new self($node, $port, $onConnection);
        $node->udpBind($port, $server->receive(...));
    }

    private function __construct(private readonly IpNode $node, private readonly int $port, private readonly \Closure $onConnection)
    {
    }

    private function receive(string $src, int $srcPort, string $datagram): void
    {
        $header = Quic::header($datagram, 0, 8);
        if ($header === null) {
            return;
        }
        $connection = $this->connections[$header['dcid']] ?? null;
        if ($connection === null) {
            if ($header['level'] !== 'initial' || strlen($datagram) < QuicConnection::MAX_DATAGRAM) {
                return; // новое соединение начинается только с полноразмерного Initial
            }
            $local = $this->node->ownsAddress($src) ? $src : ($this->node->sourceAddressFor($src) ?? '');
            $connection = new QuicConnection($this->node, $local, $this->port, $src, $srcPort, $this->node->sim->rng->getBytes(8), true, $this->node->name, $header['dcid']);
            $this->connections[$header['dcid']] = $this->connections[$connection->localCid] = $connection;
            ($this->onConnection)($connection);
        }
        $connection->receive($datagram);
    }
}
