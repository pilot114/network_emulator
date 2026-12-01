<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\TcpConnection;
use Oleg\NetworkEmulator\Proto\BitTorrent;

/**
 * Соединение с пиром BitTorrent: рукопожатие, разбор сообщений из TCP-потока и состояние
 * choke/interested с обеих сторон. Кого разблокировать, решает раздача (tit-for-tat).
 */
final class TorrentPeer
{
    public bool $amChoking = true;
    public bool $amInterested = false;
    public bool $peerChoking = true;
    public bool $peerInterested = false;
    public int $outstanding = 0;
    /** Байт получено от пира и отдано ему с прошлого пересмотра разблокировок. */
    public int $downloadedRecently = 0;
    public int $uploadedRecently = 0;
    private string $buffer = '';
    private bool $handshakeReceived = false;
    private bool $closed = false;
    /** Какие куски есть у пира (битовое поле BEP 3). */
    private string $peerBits = '';

    /** @param Torrent|null $torrent известна для исходящего соединения; для входящего — по рукопожатию */
    public function __construct(
        private readonly TorrentClient $client,
        private readonly TcpConnection $connection,
        private ?Torrent $torrent,
    ) {
        $connection->onConnected = function (): void {
            if ($this->torrent !== null) {
                $this->sendRaw(BitTorrent::handshake($this->torrent->infoHash, $this->client->peerId));
            }
        };
        $connection->onData = $this->receive(...);
        $connection->onEof = $this->drop(...);
        $connection->onError = $this->drop(...);
    }

    public function address(): string
    {
        return $this->connection->remoteIp;
    }

    public function has(int $piece): bool
    {
        return (ord($this->peerBits[$piece >> 3] ?? "\0") & (0x80 >> ($piece & 7))) !== 0;
    }

    public function sendInterested(): void
    {
        $this->amInterested = true;
        $this->sendRaw(BitTorrent::message(BitTorrent::INTERESTED));
    }

    public function sendNotInterested(): void
    {
        if ($this->amInterested) {
            $this->amInterested = false;
            $this->sendRaw(BitTorrent::message(BitTorrent::NOT_INTERESTED));
        }
    }

    public function sendHave(int $piece): void
    {
        $this->sendRaw(BitTorrent::message(BitTorrent::HAVE, pack('N', $piece)));
    }

    public function sendCancel(int $piece, int $begin, int $length): void
    {
        $this->outstanding = max(0, $this->outstanding - 1);
        $this->sendRaw(BitTorrent::message(BitTorrent::CANCEL, pack('NNN', $piece, $begin, $length)));
    }

    public function choke(): void
    {
        if (!$this->amChoking) {
            $this->amChoking = true;
            $this->sendRaw(BitTorrent::message(BitTorrent::CHOKE));
        }
    }

    public function unchoke(): void
    {
        if ($this->amChoking) {
            $this->amChoking = false;
            $this->sendRaw(BitTorrent::message(BitTorrent::UNCHOKE));
        }
    }

    public function disconnect(): void
    {
        $this->drop();
    }

    public function sendRequest(int $piece, int $begin, int $length): void
    {
        $this->outstanding++;
        $this->sendRaw(BitTorrent::message(BitTorrent::REQUEST, pack('NNN', $piece, $begin, $length)));
    }

    private function receive(string $data): void
    {
        $this->buffer .= $data;
        $offset = 0;
        if (!$this->handshakeReceived) {
            if (strlen($this->buffer) < BitTorrent::HANDSHAKE_SIZE) {
                return;
            }
            if (!$this->accept(BitTorrent::parseHandshake($this->buffer))) {
                $this->drop();

                return;
            }
            $offset = BitTorrent::HANDSHAKE_SIZE;
        }
        while (!$this->closed && strlen($this->buffer) - $offset >= 4) {
            $length = unpack('N', $this->buffer, $offset)[1];
            if ($length > BitTorrent::MAX_MESSAGE) {
                $this->drop(); // нарушение протокола

                return;
            }
            if (strlen($this->buffer) - $offset - 4 < $length) {
                break; // сообщение ещё не пришло целиком
            }
            $message = substr($this->buffer, $offset + 4, $length);
            $offset += 4 + $length;
            if ($length > 0) {
                $this->handle(ord($message[0]), substr($message, 1));
            }
        }
        $this->buffer = substr($this->buffer, $offset);
    }

    /** @param array{infoHash: string, peerId: string}|null $handshake */
    private function accept(?array $handshake): bool
    {
        if ($handshake === null) {
            return false;
        }
        if ($this->torrent === null) { // входящее соединение: раздачу определяет рукопожатие
            $this->torrent = $this->client->torrent($handshake['infoHash']);
            if ($this->torrent === null || isset($this->torrent->banned[$this->address()])) {
                return false;
            }
            $this->sendRaw(BitTorrent::handshake($this->torrent->infoHash, $this->client->peerId));
        } elseif ($handshake['infoHash'] !== $this->torrent->infoHash) {
            return false;
        }
        $this->handshakeReceived = true;
        $this->torrent->attach($this);
        if ($this->torrent->hasPieces()) {
            $this->sendRaw(BitTorrent::message(BitTorrent::BITFIELD, $this->torrent->bitfield()));
        }

        return true;
    }

    private function handle(int $id, string $payload): void
    {
        switch ($id) {
            case BitTorrent::CHOKE:
                $this->peerChoking = true;
                $this->torrent->release($this);
                break;
            case BitTorrent::UNCHOKE:
                $this->peerChoking = false;
                $this->torrent->update($this);
                break;
            case BitTorrent::INTERESTED:
                $this->peerInterested = true;
                $this->torrent->interested($this);
                break;
            case BitTorrent::NOT_INTERESTED:
                $this->peerInterested = false;
                break;
            case BitTorrent::HAVE:
                if (strlen($payload) === 4) {
                    $piece = unpack('N', $payload)[1];
                    $this->peerBits = str_pad($this->peerBits, ($piece >> 3) + 1, "\0");
                    $this->peerBits[$piece >> 3] = chr(ord($this->peerBits[$piece >> 3]) | (0x80 >> ($piece & 7)));
                    $this->torrent->update($this);
                }
                break;
            case BitTorrent::BITFIELD:
                $this->peerBits = $payload;
                $this->torrent->update($this);
                break;
            case BitTorrent::REQUEST:
                if (!$this->amChoking && strlen($payload) === 12) {
                    ['piece' => $piece, 'begin' => $begin, 'length' => $length] = unpack('Npiece/Nbegin/Nlength', $payload);
                    $block = $this->torrent->block($piece, $begin, $length);
                    if ($block !== null) {
                        $this->uploadedRecently += strlen($block);
                        $this->sendRaw(BitTorrent::message(BitTorrent::PIECE, pack('NN', $piece, $begin) . $block));
                    }
                }
                break;
            case BitTorrent::PIECE:
                if (strlen($payload) > 8) {
                    ['piece' => $piece, 'begin' => $begin] = unpack('Npiece/Nbegin', $payload);
                    $this->torrent->blockReceived($this, $piece, $begin, substr($payload, 8));
                }
                break;
        }
    }

    private function sendRaw(string $data): void
    {
        if (!$this->closed && $this->connection->canSend()) {
            $this->connection->send($data);
        }
    }

    /** Соединение закрыто или нарушен протокол: закрываем со своей стороны и выходим из раздачи. */
    private function drop(): void
    {
        if ($this->closed) {
            return;
        }
        $this->closed = true;
        $this->connection->close();
        if ($this->handshakeReceived) {
            $this->torrent->detach($this);
        }
    }
}
