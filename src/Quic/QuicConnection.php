<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Quic;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Quic;
use Oleg\NetworkEmulator\Tls\TlsSession;

/**
 * Соединение QUIC v1 (RFC 9000, 9001, 9002) поверх UDP.
 *
 * Три пространства номеров пакетов — Initial, Handshake и 1-RTT, у каждого свои ключи: Initial —
 * из идентификатора соединения, остальные — из рукопожатия TLS 1.3, которое идёт в кадрах CRYPTO.
 * Данные приложения — в потоках (кадры STREAM). Каждый пакет подтверждается кадром ACK;
 * потеря обнаруживается по порогу номеров (3) и времени (9/8 RTT), а без подтверждений — по
 * таймеру PTO. Потерянные кадры переотправляются в новых пакетах с новыми номерами — номера
 * в QUIC не повторяются. Управление перегрузкой — NewReno в байтах (RFC 9002 §7).
 */
final class QuicConnection
{
    public const MAX_DATAGRAM = 1200;
    private const PACKET_THRESHOLD = 3;
    private const TIME_THRESHOLD = 9 / 8;
    /** Наибольшая задержка подтверждения собеседника (по умолчанию RFC 9000) — входит в PTO. */
    private const MAX_ACK_DELAY = 0.025;
    private const INITIAL_RTT = 0.333;
    private const MIN_WINDOW = 2 * self::MAX_DATAGRAM;
    private const LEVELS = ['initial', 'handshake', 'application'];

    /** Соединение готово к обмену данными приложения. */
    public \Closure $onConnected;
    /** @var \Closure(int $stream, string $data, bool $fin): void данные потока по порядку */
    public \Closure $onStream;
    /** @var \Closure(string $reason): void */
    public \Closure $onError;

    public readonly TlsSession $tls;
    public bool $established = false;
    private bool $closed = false;
    private string $peerCid;
    /**
     * @var array<string, array{send: ?array, receive: ?array, next: int, received: list<int>, ackNeeded: bool, sent: array<int, array{time: float, size: int, frames: list<array>, eliciting: bool}>, crypto: string, cryptoSent: int, cryptoReceived: int, cryptoBuffer: array<int, string>, retransmit: list<array>, largestAcked: int}>
     */
    private array $spaces = [];
    /** @var array<int, array{send: string, sendOffset: int, fin: bool, finSent: bool, received: array<int, string>, receivedOffset: int, finAt: ?int}> */
    private array $streams = [];
    private int $nextBidi;
    private int $nextUni;
    private int $cwnd = 10 * self::MAX_DATAGRAM;
    private int $ssthresh = PHP_INT_MAX;
    private int $bytesInFlight = 0;
    private float $recoveryStart = -1.0;
    private ?float $srtt = null;
    private float $rttvar = 0.0;
    private float $minRtt = INF;
    private int $ptoCount = 0;
    private int $timerGeneration = 0;
    private bool $handshakeDoneSent = false;

    /**
     * @param ?string $originalDcid у сервера — DCID первого Initial клиента (из него ключи Initial)
     */
    public function __construct(
        private readonly IpNode $node,
        public readonly string $localIp,
        public readonly int $localPort,
        public readonly string $remoteIp,
        public readonly int $remotePort,
        public readonly string $localCid,
        bool $server,
        string $serverName,
        ?string $originalDcid = null,
    ) {
        $this->onConnected = $this->onStream = $this->onError = static function (): void {
        };
        foreach (self::LEVELS as $level) {
            $this->spaces[$level] = [
                'send' => null, 'receive' => null, 'next' => 0, 'received' => [], 'ackNeeded' => false, 'sent' => [],
                'crypto' => '', 'cryptoSent' => 0, 'cryptoReceived' => 0, 'cryptoBuffer' => [], 'retransmit' => [], 'largestAcked' => -1,
            ];
        }
        $this->nextBidi = $server ? 1 : 0;
        $this->nextUni = $server ? 3 : 2;
        $initialDcid = $server ? $originalDcid : $node->sim->rng->getBytes(8);
        $this->peerCid = $server ? '' : $initialDcid;
        $secrets = Quic::initialSecrets($initialDcid);
        $this->spaces['initial']['send'] = Quic::keys($server ? $secrets['server'] : $secrets['client']);
        $this->spaces['initial']['receive'] = Quic::keys($server ? $secrets['client'] : $secrets['server']);
        $this->tls = new TlsSession(
            $server,
            $node->sim->rng,
            $serverName,
            ['h3'],
            Quic::transportParameters($localCid, $server, $originalDcid),
            $this->queueCrypto(...),
            $this->installKeys(...),
            $this->handshakeComplete(...),
        );
    }

    public function start(): void
    {
        $this->tls->start();
        $this->flush();
    }

    /** Новый поток: двунаправленный (запрос HTTP/3) или однонаправленный (управляющий). */
    public function openStream(bool $bidirectional): int
    {
        if ($bidirectional) {
            $id = $this->nextBidi;
            $this->nextBidi += 4;
        } else {
            $id = $this->nextUni;
            $this->nextUni += 4;
        }
        $this->streams[$id] = $this->newStream();

        return $id;
    }

    public function send(int $stream, string $data, bool $fin = false): void
    {
        $this->streams[$stream] ??= $this->newStream();
        $this->streams[$stream]['send'] .= $data;
        $this->streams[$stream]['fin'] = $this->streams[$stream]['fin'] || $fin;
        $this->flush();
    }

    /** CONNECTION_CLOSE (кадр закрытия приложения, H3_NO_ERROR). */
    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        $frame = chr(0x1d) . Quic::varint(0x100) . Quic::varint(0);
        $this->sendPacket('application', $frame, false);
        $this->closed = true;
        $this->timerGeneration++;
    }

    /** Датаграмма от собеседника: может содержать несколько склеенных пакетов. */
    public function receive(string $datagram): void
    {
        if ($this->closed) {
            return;
        }
        for ($offset = 0; $offset < strlen($datagram);) {
            $header = Quic::header($datagram, $offset, strlen($this->localCid));
            if ($header === null) {
                return;
            }
            $space = &$this->spaces[$header['level']];
            if ($space['receive'] !== null) {
                $opened = Quic::open($datagram, $offset, $header, $space['receive'], ($space['received'] === [] ? -1 : max($space['received'])) + 1);
                if ($opened !== null && !in_array($opened['number'], $space['received'], true)) {
                    if ($header['level'] !== 'application' && $header['scid'] !== '') {
                        $this->peerCid = $header['scid']; // идентификатор, который выбрал собеседник
                    }
                    $space['received'][] = $opened['number'];
                    sort($space['received']);
                    unset($space);
                    $this->processFrames($header['level'], Quic::frames($opened['frames']));
                }
            }
            unset($space);
            $offset = $header['end'];
        }
        $this->flush();
    }

    private function processFrames(string $level, array $frames): void
    {
        $eliciting = false;
        foreach ($frames as $frame) {
            if ($frame['type'] !== Quic::ACK) {
                $eliciting = true;
            }
            match ($frame['type']) {
                Quic::ACK => $this->onAck($level, $frame['ranges'], $frame['largest']),
                Quic::CRYPTO => $this->onCrypto($level, $frame['offset'], $frame['data']),
                Quic::STREAM => $this->onStreamFrame($frame['id'], $frame['offset'], $frame['data'], $frame['fin']),
                Quic::HANDSHAKE_DONE => $this->confirmed(),
                Quic::CONNECTION_CLOSE => $this->peerClosed($frame['code']),
                default => null,
            };
        }
        if ($eliciting) {
            $this->spaces[$level]['ackNeeded'] = true; // ACK уйдёт в ближайшем пакете, обычно сразу
        }
    }

    // --- рукопожатие -------------------------------------------------------------------

    private function queueCrypto(string $level, string $bytes): void
    {
        $this->spaces[$level]['crypto'] .= $bytes;
    }

    private function installKeys(string $level, string $client, string $server, string $clientRandom): void
    {
        $this->node->sim->secret(TlsSession::keylog($level, $client, $server, $clientRandom));
        $this->spaces[$level]['send'] = Quic::keys($this->tls->server ? $server : $client);
        $this->spaces[$level]['receive'] = Quic::keys($this->tls->server ? $client : $server);
    }

    private function onCrypto(string $level, int $offset, string $data): void
    {
        $space = &$this->spaces[$level];
        if ($offset + strlen($data) <= $space['cryptoReceived']) {
            return;
        }
        $space['cryptoBuffer'][$offset] = $data;
        ksort($space['cryptoBuffer']);
        $ready = '';
        foreach ($space['cryptoBuffer'] as $start => $chunk) {
            if ($start > $space['cryptoReceived']) {
                break;
            }
            unset($space['cryptoBuffer'][$start]);
            $tail = substr($chunk, $space['cryptoReceived'] - $start);
            $ready .= $tail;
            $space['cryptoReceived'] += strlen($tail);
        }
        unset($space);
        if ($ready !== '') {
            $this->tls->receive($level === 'application' ? 'handshake' : $level, $ready);
        }
    }

    private function handshakeComplete(): void
    {
        $this->established = true;
        if ($this->tls->server) {
            $this->handshakeDoneSent = false; // HANDSHAKE_DONE уйдёт в ближайшем пакете 1-RTT
        }
        ($this->onConnected)();
    }

    /** Рукопожатие подтверждено: ключи Initial и Handshake больше не нужны. */
    private function confirmed(): void
    {
        foreach (['initial', 'handshake'] as $level) {
            foreach ($this->spaces[$level]['sent'] as $info) {
                if ($info['eliciting']) {
                    $this->bytesInFlight -= $info['size'];
                }
            }
            $this->spaces[$level]['sent'] = $this->spaces[$level]['retransmit'] = [];
            $this->spaces[$level]['ackNeeded'] = false;
        }
    }

    private function peerClosed(int $code): void
    {
        $this->closed = true;
        $this->timerGeneration++;
    }

    // --- потоки ------------------------------------------------------------------------

    /** @return array{send: string, sendOffset: int, fin: bool, finSent: bool, received: array<int, string>, receivedOffset: int, finAt: ?int} */
    private function newStream(): array
    {
        return ['send' => '', 'sendOffset' => 0, 'fin' => false, 'finSent' => false, 'received' => [], 'receivedOffset' => 0, 'finAt' => null];
    }

    private function onStreamFrame(int $id, int $offset, string $data, bool $fin): void
    {
        $this->streams[$id] ??= $this->newStream();
        $stream = &$this->streams[$id];
        if ($fin) {
            $stream['finAt'] = $offset + strlen($data);
        }
        if ($offset + strlen($data) > $stream['receivedOffset']) {
            $stream['received'][$offset] = $data;
        }
        ksort($stream['received']);
        $ready = '';
        foreach ($stream['received'] as $start => $chunk) {
            if ($start > $stream['receivedOffset']) {
                break;
            }
            unset($stream['received'][$start]);
            $tail = substr($chunk, max(0, $stream['receivedOffset'] - $start));
            $ready .= $tail;
            $stream['receivedOffset'] += strlen($tail);
        }
        $complete = $stream['finAt'] !== null && $stream['receivedOffset'] === $stream['finAt'];
        if ($complete) {
            $stream['finAt'] = -1; // FIN доставлен
        }
        unset($stream);
        if ($ready !== '' || $complete) {
            ($this->onStream)($id, $ready, $complete);
        }
    }

    // --- отправка ------------------------------------------------------------------------

    /** Пакеты во все пространства: подтверждения, CRYPTO, повторы и данные потоков — пока позволяет окно. */
    private function flush(): void
    {
        if ($this->closed) {
            return;
        }
        foreach (self::LEVELS as $level) {
            while ($this->spaces[$level]['send'] !== null) {
                $frames = $this->buildFrames($level);
                if ($frames === null) {
                    break;
                }
                [$payload, $records, $eliciting] = $frames;
                $this->sendPacket($level, $payload, $eliciting, $records);
            }
        }
    }

    /**
     * Кадры следующего пакета пространства; null — отправлять нечего или окно перегрузки занято.
     *
     * @return ?array{0: string, 1: list<array>, 2: bool}
     */
    private function buildFrames(string $level): ?array
    {
        $space = &$this->spaces[$level];
        $budget = self::MAX_DATAGRAM - 60;
        $payload = '';
        $records = [];
        if ($space['ackNeeded'] && $space['received'] !== []) {
            $payload .= Quic::ack($space['received']);
            $space['ackNeeded'] = false;
        }
        $windowOpen = $this->bytesInFlight + self::MAX_DATAGRAM <= $this->cwnd;
        // повторы потерянных кадров — первыми
        while ($windowOpen && $space['retransmit'] !== [] && strlen($payload) < $budget) {
            $record = array_shift($space['retransmit']);
            $payload .= $this->encode($record);
            $records[] = $record;
        }
        if ($windowOpen && $space['cryptoSent'] < strlen($space['crypto'])) {
            $chunk = substr($space['crypto'], $space['cryptoSent'], max(0, $budget - strlen($payload) - 8));
            $record = ['type' => Quic::CRYPTO, 'offset' => $space['cryptoSent'], 'data' => $chunk];
            $space['cryptoSent'] += strlen($chunk);
            $payload .= $this->encode($record);
            $records[] = $record;
        }
        if ($level === 'application' && $this->established && $windowOpen) {
            if ($this->tls->server && !$this->handshakeDoneSent) {
                $this->handshakeDoneSent = true;
                $records[] = ['type' => Quic::HANDSHAKE_DONE];
                $payload .= chr(Quic::HANDSHAKE_DONE);
            }
            foreach ($this->streams as $id => &$stream) {
                $pending = strlen($stream['send']) - $stream['sendOffset'];
                if ($pending <= 0 && !($stream['fin'] && !$stream['finSent'])) {
                    continue;
                }
                $room = $budget - strlen($payload) - 16;
                if ($room <= 0) {
                    break;
                }
                $chunk = substr($stream['send'], $stream['sendOffset'], $room);
                $fin = $stream['fin'] && $stream['sendOffset'] + strlen($chunk) === strlen($stream['send']);
                $record = ['type' => Quic::STREAM, 'id' => $id, 'offset' => $stream['sendOffset'], 'data' => $chunk, 'fin' => $fin];
                $stream['sendOffset'] += strlen($chunk);
                $stream['finSent'] = $stream['finSent'] || $fin;
                $payload .= $this->encode($record);
                $records[] = $record;
            }
            unset($stream);
        }
        unset($space);
        if ($payload === '') {
            return null;
        }

        return [$payload, $records, $records !== []];
    }

    /** @param array<string, mixed> $record */
    private function encode(array $record): string
    {
        return match ($record['type']) {
            Quic::CRYPTO => Quic::crypto($record['offset'], $record['data']),
            Quic::STREAM => Quic::stream($record['id'], $record['offset'], $record['data'], $record['fin']),
            Quic::HANDSHAKE_DONE => chr(Quic::HANDSHAKE_DONE),
            Quic::PING => chr(Quic::PING),
        };
    }

    /** @param list<array<string, mixed>> $records кадры, которые придётся повторить при потере */
    private function sendPacket(string $level, string $payload, bool $eliciting, array $records = []): void
    {
        $space = &$this->spaces[$level];
        $number = $space['next']++;
        if (strlen($payload) < 4) {
            $payload = str_pad($payload, 4, "\0"); // образец для защиты заголовка должен поместиться
        }
        // Initial клиента (и сервера с данными) дополняется до 1200 байт — защита от усиления
        $minimum = $level === 'initial' && $eliciting ? self::MAX_DATAGRAM : 0;
        $packet = Quic::seal($level, $this->peerCid, $this->localCid, $number, $payload, $space['send'], $minimum);
        if ($eliciting) {
            $space['sent'][$number] = ['time' => $this->node->sim->now(), 'size' => strlen($packet), 'frames' => $records, 'eliciting' => true];
            $this->bytesInFlight += strlen($packet);
        }
        unset($space);
        $this->node->udpSend($this->localPort, $this->remoteIp, $this->remotePort, $packet);
        if ($eliciting) {
            $this->armTimer();
        }
    }

    // --- подтверждения и потери (RFC 9002) --------------------------------------------------

    /** @param list<array{0: int, 1: int}> $ranges */
    private function onAck(string $level, array $ranges, int $largest): void
    {
        $now = $this->node->sim->now();
        $space = &$this->spaces[$level];
        $newlyAcked = false;
        foreach ($space['sent'] as $number => $info) {
            foreach ($ranges as [$low, $high]) {
                if ($number >= $low && $number <= $high) {
                    unset($space['sent'][$number]);
                    $this->bytesInFlight -= $info['size'];
                    if ($number === $largest) {
                        $this->sampleRtt($now - $info['time']);
                    }
                    $this->grow($info);
                    $newlyAcked = true;
                    break;
                }
            }
        }
        $space['largestAcked'] = max($space['largestAcked'], $largest);
        unset($space);
        if ($newlyAcked) {
            $this->ptoCount = 0;
            $this->detectLosses($level, $now);
            $this->armTimer();
        }
    }

    /** @param array{time: float, size: int} $info */
    private function grow(array $info): void
    {
        if ($info['time'] <= $this->recoveryStart) {
            return; // отправлен до начала восстановления
        }
        $this->cwnd += $this->cwnd < $this->ssthresh ? $info['size'] : intdiv(self::MAX_DATAGRAM * $info['size'], $this->cwnd);
    }

    private function detectLosses(string $level, float $now): void
    {
        $space = &$this->spaces[$level];
        $delay = self::TIME_THRESHOLD * max($this->srtt ?? self::INITIAL_RTT, $this->minRtt === INF ? 0.0 : $this->minRtt);
        $lost = [];
        foreach ($space['sent'] as $number => $info) {
            if ($number >= $space['largestAcked']) {
                continue;
            }
            if ($space['largestAcked'] - $number >= self::PACKET_THRESHOLD || $now - $info['time'] >= $delay) {
                $lost[$number] = $info;
            }
        }
        foreach ($lost as $number => $info) {
            unset($space['sent'][$number]);
            $this->bytesInFlight -= $info['size'];
            foreach ($info['frames'] as $frame) {
                $space['retransmit'][] = $frame; // данные повторяются в новом пакете
            }
        }
        unset($space);
        if ($lost !== []) {
            $newest = max(array_column($lost, 'time'));
            if ($newest > $this->recoveryStart) {
                // одно сокращение окна на период восстановления
                $this->recoveryStart = $now;
                $this->ssthresh = max(intdiv($this->cwnd, 2), self::MIN_WINDOW);
                $this->cwnd = $this->ssthresh;
            }
        }
    }

    private function sampleRtt(float $rtt): void
    {
        $this->minRtt = min($this->minRtt, $rtt);
        if ($this->srtt === null) {
            $this->srtt = $rtt;
            $this->rttvar = $rtt / 2;
        } else {
            $this->rttvar = 0.75 * $this->rttvar + 0.25 * abs($this->srtt - $rtt);
            $this->srtt = 0.875 * $this->srtt + 0.125 * $rtt;
        }
    }

    /** Таймер PTO: нет подтверждений — пробный пакет с самыми старыми данными, интервал удваивается. */
    private function armTimer(): void
    {
        $generation = ++$this->timerGeneration;
        $outstanding = false;
        foreach ($this->spaces as $space) {
            if ($space['sent'] !== []) {
                $outstanding = true;
                break;
            }
        }
        if (!$outstanding || $this->closed) {
            return;
        }
        $pto = (($this->srtt ?? self::INITIAL_RTT) + max(4 * $this->rttvar, 0.001) + self::MAX_ACK_DELAY) * (2 ** $this->ptoCount);
        $this->node->sim->after($pto, function () use ($generation): void {
            if ($generation !== $this->timerGeneration || $this->closed) {
                return;
            }
            if (++$this->ptoCount > 8) {
                $this->closed = true;
                ($this->onError)('QUIC: собеседник не отвечает (PTO)');

                return;
            }
            foreach (self::LEVELS as $level) {
                $space = &$this->spaces[$level];
                if ($space['sent'] === []) {
                    unset($space);
                    continue;
                }
                // самый старый неподтверждённый пакет считаем потерянным и повторяем его кадры
                $number = array_key_first($space['sent']);
                $info = $space['sent'][$number];
                unset($space['sent'][$number]);
                $this->bytesInFlight -= $info['size'];
                array_push($space['retransmit'], ...($info['frames'] ?: [['type' => Quic::PING]]));
                unset($space);
            }
            $this->flush();
            $this->armTimer();
        });
    }
}
