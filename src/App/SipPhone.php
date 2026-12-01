<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\Proto\Rtp;

/**
 * IP-телефон: SIP (RFC 3261) поверх UDP 5060 и голос G.711 μ-law по RTP — 20 мс речи
 * (160 байт) в пакете, 50 пакетов в секунду в каждую сторону.
 *
 * Вызов: INVITE с описанием SDP → 100 Trying → 180 Ringing → через секунду 200 OK с ответным SDP →
 * ACK → разговор → BYE → 200 OK. INVITE и BYE повторяются, пока не придёт ответ (таймер A).
 * Каждая сторона оценивает качество звонка по E-модели (ITU-T G.107): потери (с учётом
 * опоздавших к буферу джиттера пакетов), задержка «рот — ухо», джиттер → R-фактор и MOS.
 */
final class SipPhone
{
    public const PORT = 5060;
    private const RTP_PORT = 16384;
    private const PACKET = 0.02;
    private const SAMPLES = 160;
    private const RING = 1.0;
    private const JITTER_BUFFER = 0.04;
    private const RETRANSMIT = 0.5;

    /** @var \WeakMap<IpNode, self> */
    private static ?\WeakMap $phones = null;
    /** @var array<string, array<string, mixed>> Call-ID → звонок */
    private array $calls = [];
    private int $nextRtpPort = self::RTP_PORT;

    public static function of(IpNode $node): self
    {
        self::$phones ??= new \WeakMap();

        return self::$phones[$node] ??= new self($node);
    }

    /** Сервис sip: телефон принимает звонки. */
    public static function install(IpNode $node): void
    {
        self::of($node);
    }

    private function __construct(private readonly IpNode $node)
    {
        $node->udpBind(self::PORT, $this->receive(...));
    }

    /** Исходящий звонок на $target длительностью $seconds. */
    public function call(string $target, int $seconds): void
    {
        DnsClient::resolve($this->node, $target, function (?string $address, ?string $error) use ($target, $seconds): void {
            if ($address === null) {
                $this->node->log("звонок $target: $error");

                return;
            }
            $local = $this->node->sourceAddressFor($address);
            if ($local === null) {
                $this->node->log("звонок $target: нет маршрута до $address");

                return;
            }
            $id = bin2hex($this->node->sim->rng->getBytes(8)) . "@$local";
            $call = [
                'id' => $id, 'role' => 'caller', 'target' => $target, 'peer' => $address, 'local' => $local, 'seconds' => $seconds,
                'tag' => bin2hex($this->node->sim->rng->getBytes(4)), 'peerTag' => '', 'rtpPort' => $this->allocatePort(), 'peerRtp' => null,
                'state' => 'calling', 'cseq' => 1, 'startedAt' => $this->node->sim->now(), 'answeredAt' => null,
            ];
            $this->calls[$id] = $call;
            $this->node->log("звонок $target ($address): INVITE");
            $this->sendRequest($id, 'INVITE', $this->sdp($call));
        });
    }

    private function allocatePort(): int
    {
        $port = $this->nextRtpPort;
        $this->nextRtpPort += 2; // RTP — чётный порт, RTCP — следующий
        $this->node->udpBind($port, fn(string $src, int $srcPort, string $payload) => $this->media($port, $payload));

        return $port;
    }

    private function receive(string $src, int $srcPort, string $payload): void
    {
        $message = self::parse($payload);
        if ($message === null) {
            return;
        }
        $id = $message['headers']['call-id'] ?? '';
        if ($message['request'] !== null) {
            $this->request($src, $message, $id);
        } else {
            $this->response($message, $id);
        }
    }

    /** @param array{request: ?string, status: ?int, headers: array<string, string>, body: string} $message */
    private function request(string $src, array $message, string $id): void
    {
        $call = $this->calls[$id] ?? null;
        if ($message['request'] === 'INVITE') {
            if ($call !== null) {
                $this->respond($message, $call['state'] === 'connected' ? 200 : 180, $call); // повтор INVITE

                return;
            }
            $local = $this->node->sourceAddressFor($src) ?? $this->node->ports[0]->ip;
            $call = [
                'id' => $id, 'role' => 'callee', 'target' => $src, 'peer' => $src, 'local' => $local, 'seconds' => 0,
                'tag' => bin2hex($this->node->sim->rng->getBytes(4)), 'peerTag' => self::tag($message['headers']['from'] ?? ''),
                'rtpPort' => $this->allocatePort(), 'peerRtp' => self::rtpPort($message['body']), 'state' => 'ringing',
                'cseq' => 1, 'startedAt' => $this->node->sim->now(), 'answeredAt' => null, 'invite' => $message,
            ];
            $this->calls[$id] = $call;
            $this->respond($message, 100, $call);
            $this->respond($message, 180, $call);
            $this->node->log("звонок от $src: звонит");
            $this->node->sim->after(self::RING, function () use ($id): void {
                $call = &$this->calls[$id];
                if ($call['state'] !== 'ringing') {
                    return;
                }
                $call['state'] = 'answered';
                $call['answer'] = $this->sdp($call);
                $this->node->log("звонок от {$call['peer']}: ответ (200 OK)");
                unset($call);
                $this->answer($id, self::RETRANSMIT);
            });
        } elseif ($message['request'] === 'ACK' && $call !== null && $call['state'] === 'answered') {
            $this->connect($id);
        } elseif ($message['request'] === 'BYE' && $call !== null) {
            $this->respond($message, 200, $call);
            $this->hangUp($id, 'собеседник положил трубку');
        }
    }

    /** @param array{status: ?int, headers: array<string, string>, body: string} $message */
    private function response(array $message, string $id): void
    {
        $call = &$this->calls[$id];
        if ($call === null) {
            unset($this->calls[$id]);

            return;
        }
        $method = preg_replace('/^\d+\s+/', '', $message['headers']['cseq'] ?? '');
        if ($method === 'INVITE') {
            if ($call['state'] === 'calling') {
                $call['state'] = 'proceeding'; // ответ получен — INVITE больше не повторяем
            }
            if ($message['status'] === 180 && $call['state'] === 'proceeding') {
                $this->node->log("звонок {$call['target']}: звонит (180 Ringing)");
            }
            if ($message['status'] === 200) {
                $call['peerTag'] = self::tag($message['headers']['to'] ?? '');
                $call['peerRtp'] = self::rtpPort($message['body']);
                $this->sendRequest($id, 'ACK', '', cseq: 1);
                if ($call['state'] !== 'connected') {
                    unset($call);
                    $this->connect($id);
                }
            }
        } elseif ($method === 'BYE' && $message['status'] === 200) {
            $call['state'] = 'closed';
        }
    }

    /** 200 OK повторяется, пока не придёт ACK (таймер G). */
    private function answer(string $id, float $interval): void
    {
        $call = $this->calls[$id];
        if ($call['state'] !== 'answered') {
            return;
        }
        $this->respond($call['invite'], 200, $call, $call['answer']);
        if ($interval <= 4) {
            $this->node->sim->after($interval, fn() => $this->answer($id, $interval * 2));
        }
    }

    /** Разговор: обе стороны шлют голос каждые 20 мс. */
    private function connect(string $id): void
    {
        $call = &$this->calls[$id];
        $call['state'] = 'connected';
        $call['answeredAt'] = $this->node->sim->now();
        $call['ssrc'] = $this->node->sim->rng->getInt(1, 0x7FFFFFFF);
        $call['seq'] = $this->node->sim->rng->getInt(0, 0xFFFF);
        $call['ts'] = $this->node->sim->rng->getInt(0, 0x7FFFFFFF);
        $call['sent'] = 0;
        $call['stats'] = ['received' => 0, 'late' => 0, 'first' => null, 'last' => null, 'jitter' => 0.0, 'transit' => null, 'delay' => 0.0, 'base' => null, 'baseTs' => null];
        if ($call['role'] === 'caller') {
            $this->node->log("звонок {$call['target']}: соединено, разговор {$call['seconds']} с");
            $this->node->sim->after($call['seconds'], fn() => $this->hangUp($id, 'положили трубку', initiator: true));
        }
        unset($call);
        $this->speak($id);
    }

    private function speak(string $id): void
    {
        $call = &$this->calls[$id];
        if ($call['state'] !== 'connected' || $call['peerRtp'] === null) {
            return;
        }
        // тишина в μ-law; в начале — момент отправки, как у измерительных зондов: по нему считается задержка
        $voice = pack('E', $this->node->sim->now()) . str_repeat("\xFF", self::SAMPLES - 8);
        $packet = new Rtp(0, ($call['seq'] + $call['sent']) & 0xFFFF, $call['ts'] + $call['sent'] * self::SAMPLES, $call['ssrc'], $voice);
        $call['sent']++;
        $this->node->udpSend($call['rtpPort'], $call['peer'], $call['peerRtp'], $packet->encode());
        unset($call);
        $this->node->sim->after(self::PACKET, fn() => $this->speak($id));
    }

    /** Голос от собеседника: опоздавший к буферу джиттера пакет — всё равно что потерянный. */
    private function media(int $port, string $payload): void
    {
        foreach ($this->calls as $id => $call) {
            if ($call['rtpPort'] !== $port || $call['state'] !== 'connected') {
                continue;
            }
            $packet = Rtp::decode($payload);
            $now = $this->node->sim->now();
            $stats = &$this->calls[$id]['stats'];
            $stats['delay'] += $now - unpack('E', $packet->payload)[1];
            $stats['first'] ??= $packet->sequence;
            $stats['last'] = $packet->sequence;
            $stats['base'] ??= $now;
            $stats['baseTs'] ??= $packet->timestamp;
            // плановое время воспроизведения: первый пакет + буфер джиттера + шаг по часам RTP
            $playout = $stats['base'] + self::JITTER_BUFFER + (($packet->timestamp - $stats['baseTs']) & 0xFFFFFFFF) / 8000;
            if ($now > $playout) {
                $stats['late']++;
            }
            $stats['received']++;
            $transit = $now - (($packet->timestamp - $stats['baseTs']) & 0xFFFFFFFF) / 8000;
            if ($stats['transit'] !== null) {
                $stats['jitter'] += (abs($transit - $stats['transit']) - $stats['jitter']) / 16;
            }
            $stats['transit'] = $transit;
            unset($stats);

            return;
        }
    }

    private function hangUp(string $id, string $reason, bool $initiator = false): void
    {
        $call = $this->calls[$id] ?? null;
        if ($call === null || $call['state'] !== 'connected') {
            return;
        }
        $this->calls[$id]['state'] = $initiator ? 'closing' : 'closed';
        if ($initiator) {
            $this->sendRequest($id, 'BYE', '', cseq: 2);
        }
        $this->report($call, $reason);
    }

    /** @param array<string, mixed> $call */
    private function report(array $call, string $reason): void
    {
        $stats = $call['stats'];
        if ($stats['received'] === 0) {
            $this->node->log("звонок с {$call['peer']}: $reason — голос не дошёл ни разу");

            return;
        }
        $expected = max($stats['received'], (($stats['last'] - $stats['first']) & 0xFFFF) + 1);
        $lost = $expected - $stats['received'] + $stats['late'];
        $loss = 100 * $lost / $expected;
        // задержка «рот — ухо»: сеть (по первому пакету), буфер джиттера, пакетизация и кодек
        $network = $stats['delay'] / $stats['received'];
        $delay = ($network + self::JITTER_BUFFER + self::PACKET + 0.005) * 1000;
        $id = 0.024 * $delay + ($delay > 177.3 ? 0.11 * ($delay - 177.3) : 0);
        $ie = (95 - 0) * $loss / ($loss + 25.1); // G.711 с маскировкой потерь: Ie = 0, Bpl = 25.1
        $r = max(0, min(100, 93.2 - $id - $ie));
        $mos = $r <= 0 ? 1.0 : 1 + 0.035 * $r + 7e-6 * $r * ($r - 60) * (100 - $r);
        $this->node->log(sprintf(
            'звонок с %s: %s; потери %.1f%% (из них опоздали к буферу: %d), джиттер %.2f мс, задержка «рот — ухо» %.0f мс, R=%.0f, MOS %.2f — %s',
            $call['peer'],
            $reason,
            $loss,
            $stats['late'],
            $stats['jitter'] * 1000,
            $delay,
            $r,
            $mos,
            match (true) {
                $mos >= 4.3 => 'отлично',
                $mos >= 4.0 => 'хорошо',
                $mos >= 3.6 => 'приемлемо',
                $mos >= 3.1 => 'плохо, заметные помехи',
                default => 'разговаривать почти невозможно',
            },
        ));
    }

    // --- сообщения SIP --------------------------------------------------------------------

    /** @param array<string, mixed> $call */
    private function sdp(array $call): string
    {
        $session = $this->node->sim->rng->getInt(1000, 9999);

        return "v=0\r\no={$this->node->name} $session $session IN IP4 {$call['local']}\r\ns=network-emulator\r\nc=IN IP4 {$call['local']}\r\nt=0 0\r\n"
            . "m=audio {$call['rtpPort']} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=ptime:20\r\n";
    }

    private function sendRequest(string $id, string $method, string $body, int $cseq = 1): void
    {
        $call = $this->calls[$id];
        $branch = 'z9hG4bK' . bin2hex($this->node->sim->rng->getBytes(6));
        $to = "<sip:{$call['target']}@{$call['peer']}>" . ($call['peerTag'] !== '' ? ";tag={$call['peerTag']}" : '');
        $message = "$method sip:{$call['target']}@{$call['peer']} SIP/2.0\r\n"
            . "Via: SIP/2.0/UDP {$call['local']}:" . self::PORT . ";branch=$branch\r\nMax-Forwards: 70\r\n"
            . "From: <sip:{$this->node->name}@{$call['local']}>;tag={$call['tag']}\r\nTo: $to\r\nCall-ID: $id\r\nCSeq: $cseq $method\r\n"
            . "Contact: <sip:{$this->node->name}@{$call['local']}>\r\n"
            . ($body === '' ? '' : "Content-Type: application/sdp\r\n") . 'Content-Length: ' . strlen($body) . "\r\n\r\n" . $body;
        $this->node->udpSend(self::PORT, $call['peer'], self::PORT, $message);
        if ($method === 'INVITE' || $method === 'BYE') {
            $state = $method === 'INVITE' ? 'calling' : 'closing';
            $this->retransmit($id, $message, $state, self::RETRANSMIT);
        }
    }

    /** Таймер A: запрос повторяется с удвоением интервала, пока звонок в том же состоянии. */
    private function retransmit(string $id, string $message, string $state, float $interval): void
    {
        $this->node->sim->after($interval, function () use ($id, $message, $state, $interval): void {
            $call = $this->calls[$id] ?? null;
            if ($call === null || $call['state'] !== $state) {
                return;
            }
            if ($interval > 8) {
                $this->node->log("звонок {$call['target']}: нет ответа на SIP");
                $this->calls[$id]['state'] = 'failed';

                return;
            }
            $this->node->udpSend(self::PORT, $call['peer'], self::PORT, $message);
            $this->retransmit($id, $message, $state, $interval * 2);
        });
    }

    /** @param array{headers: array<string, string>} $request */
    private function respond(array $request, int $status, array $call, string $body = ''): void
    {
        $reasons = [100 => 'Trying', 180 => 'Ringing', 200 => 'OK'];
        $headers = $request['headers'];
        $to = ($headers['to'] ?? '') . ($status > 100 && !str_contains($headers['to'] ?? '', 'tag=') ? ";tag={$call['tag']}" : '');
        $message = "SIP/2.0 $status {$reasons[$status]}\r\nVia: {$headers['via']}\r\nFrom: {$headers['from']}\r\nTo: $to\r\n"
            . "Call-ID: {$headers['call-id']}\r\nCSeq: {$headers['cseq']}\r\n"
            . ($status === 200 ? "Contact: <sip:{$this->node->name}@{$call['local']}>\r\n" : '')
            . ($body === '' ? '' : "Content-Type: application/sdp\r\n") . 'Content-Length: ' . strlen($body) . "\r\n\r\n" . $body;
        $this->node->udpSend(self::PORT, $call['peer'], self::PORT, $message);
    }

    /** @return ?array{request: ?string, status: ?int, headers: array<string, string>, body: string} */
    public static function parse(string $payload): ?array
    {
        $end = strpos($payload, "\r\n\r\n");
        if ($end === false) {
            return null;
        }
        $lines = explode("\r\n", substr($payload, 0, $end));
        $first = array_shift($lines);
        $headers = [];
        foreach ($lines as $line) {
            [$name, $value] = array_map('trim', explode(':', $line, 2) + [1 => '']);
            $headers[strtolower($name)] = $value;
        }
        $request = preg_match('/^([A-Z]+) sip:/', $first, $m) ? $m[1] : null;
        $status = preg_match('~^SIP/2\.0 (\d{3})~', $first, $m) ? (int) $m[1] : null;

        return ['request' => $request, 'status' => $status, 'headers' => $headers, 'body' => substr($payload, $end + 4), 'first' => $first];
    }

    private static function tag(string $header): string
    {
        return preg_match('/;tag=([^;\s]+)/', $header, $m) ? $m[1] : '';
    }

    private static function rtpPort(string $sdp): ?int
    {
        return preg_match('/^m=audio (\d+)/m', $sdp, $m) ? (int) $m[1] : null;
    }
}
