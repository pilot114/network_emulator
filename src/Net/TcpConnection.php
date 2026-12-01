<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Net;

use Oleg\NetworkEmulator\Net\Congestion\CongestionControl;
use Oleg\NetworkEmulator\Proto\Icmp;
use Oleg\NetworkEmulator\Proto\Icmp6;
use Oleg\NetworkEmulator\Proto\Tcp;

/**
 * TCP-соединение (RFC 9293): тройное рукопожатие с опциями, скользящее окно, закрытие через FIN
 * и TIME_WAIT.
 *
 * Опции согласуются в SYN: MSS, масштабирование окна (RFC 7323, окно приёма до 4 МБ), SACK
 * (RFC 2018) и метки времени. Получатель хранит пришедшие не по порядку данные и сообщает о них
 * блоками SACK; подтверждения откладываются (каждый второй сегмент или 40 мс). Отправитель
 * склеивает мелкие записи (Нейгл) и не шлёт мелких сегментов, пока ждёт место в окне.
 *
 * Надёжность: таймер ретрансмиссии по RFC 6298 (время в пути — по сегментам без повторов),
 * быстрая ретрансмиссия по трём дубликатам ACK или по SACK. С SACK восстановление по RFC 6675:
 * повторяются только дыры, а оценка данных в сети (pipe) не превышает окна. Без SACK — NewReno
 * (RFC 6582): повтор первого неподтверждённого сегмента на каждое частичное подтверждение.
 * Окно перегрузки ведёт выбранный алгоритм (Tahoe, NewReno, CUBIC, BBR), BBR ещё и задаёт темп.
 *
 * Начальный номер меньше 2^31, а объёмы в модели заведомо меньше 2^31, поэтому номера
 * последовательности не переполняются и сравниваются как обычные числа.
 */
final class TcpConnection
{
    /** MSS при MTU 1500: минус заголовки IPv4 и TCP (по 20 байт); для IPv6 заголовок IP — 40 байт. */
    public const MSS = 1460;
    private const MSS6 = 1440;
    /** MSS собеседника, если он не прислал опцию (RFC 9293). */
    private const DEFAULT_MSS = 536;
    private const RECEIVE_BUFFER = 4 * 1024 * 1024;
    private const WINDOW_SHIFT = 7;
    private const MAX_RETRIES = 6;
    private const MIN_RTO = 0.2;
    private const MAX_RTO = 60.0;
    private const TIME_WAIT = 2.0; // 2·MSL, сокращено для модели
    private const DELAYED_ACK = 0.04;
    private const DUP_THRESHOLD = 3;
    /** Состояния, в которых можно передавать данные и FIN. */
    private const SENDING_STATES = ['ESTABLISHED', 'CLOSE_WAIT', 'FIN_WAIT_1', 'CLOSING', 'LAST_ACK'];

    public string $state = 'CLOSED';
    public int $retransmissions = 0;
    /** TCP_NODELAY: без алгоритма Нейгла — как у TLS и HTTP/2 в браузерах и серверах. */
    public bool $noDelay = false;
    /** Соединение установлено. */
    public \Closure $onConnected;
    /** @var \Closure(string): void пришли данные (по порядку) */
    public \Closure $onData;
    /** Собеседник закрыл передачу (FIN). */
    public \Closure $onEof;
    /** @var \Closure(string): void соединение разорвано */
    public \Closure $onError;

    private readonly TcpSettings $settings;
    private readonly CongestionControl $cc;
    private readonly int $mss;
    private readonly int $headers;
    private int $peerMss = self::DEFAULT_MSS;
    private bool $sack = false;
    private bool $timestamps = false;
    private int $sendScale = 0;
    private int $receiveScale = 0;
    private int $tsRecent = 0;
    private bool $synRetransmitted = false;
    private float $synSentAt = 0.0;

    // --- отправка ---------------------------------------------------------------------
    private readonly int $iss;
    private int $sndUna;
    private int $sndNxt;
    private int $sndMax;
    /**
     * Буфер отправки: байт с номером $sndUna лежит по смещению $sndBufStart.
     * Подтверждённое начало отрезается не на каждый ACK, а пачками.
     */
    private string $sndBuf = '';
    private int $sndBufStart = 0;
    /** Приложение вызвало close(): после данных нужно отправить FIN. */
    private bool $closing = false;
    private int $peerWindow = 65535;
    /** @var array<int, array{end: int, sentAt: float, delivered: int, deliveredAt: float, retransmitted: bool}> отправленные сегменты по начальному номеру */
    private array $inFlight = [];
    /** @var list<array{0: int, 1: int}> подтверждённые через SACK диапазоны выше sndUna, по порядку */
    private array $sacked = [];
    private int $dupAcks = 0;
    private bool $inRecovery = false;
    private int $recoverPoint = 0;
    /** Всё ниже этого номера в восстановлении уже повторено. */
    private int $highRxt = 0;
    /** Без SACK: повторить первый неподтверждённый сегмент вне окна (быстрая ретрансмиссия). */
    private bool $retransmitFirst = false;
    /** Всего доставлено байт и когда — для оценки скорости доставки (BBR). */
    private int $delivered = 0;
    private float $deliveredAt = 0.0;
    /** Размер сегментов, которыми идёт передача (уменьшается по Path MTU Discovery). */
    private int $segmentInUse = PHP_INT_MAX;
    private float $nextSendTime = 0.0;
    private bool $pacingScheduled = false;

    // --- приём ------------------------------------------------------------------------
    private int $rcvNxt = 0;
    /** @var array<int, string> данные не по порядку: начальный номер → байты */
    private array $outOfOrder = [];
    private ?int $lastOutOfOrder = null;
    private ?int $finSequence = null;
    private int $ackPending = 0;
    private int $delayedAckTimer = 0;

    // --- таймер ретрансмиссии -----------------------------------------------------------
    private float $rto = 1.0;
    private ?float $srtt = null;
    private float $rttvar = 0.0;
    private int $retries = 0;
    /** Поколение таймера: срабатывание устаревшего таймера игнорируется. */
    private int $timer = 0;
    private bool $timerRunning = false;

    public function __construct(
        private readonly IpNode $node,
        public readonly string $localIp,
        public readonly int $localPort,
        public readonly string $remoteIp,
        public readonly int $remotePort,
        ?int $iss = null,
    ) {
        $this->settings = $node->tcp;
        $v6 = str_contains($localIp, ':');
        $this->headers = $v6 ? 60 : 40;
        $this->mss = min($v6 ? self::MSS6 : self::MSS, $node->pathMtu($remoteIp) - $this->headers);
        $this->cc = CongestionControl::create($this->settings->congestion, $this->mss);
        $this->iss = $iss ?? $node->sim->rng->getInt(0, 0x7FFFFFFF);
        $this->sndUna = $this->sndNxt = $this->sndMax = $this->recoverPoint = $this->iss;
        $this->onConnected = $this->onData = $this->onEof = $this->onError = static function (): void {
        };
    }

    public static function makeKey(string $localIp, int $localPort, string $remoteIp, int $remotePort): string
    {
        return "$localIp:$localPort-$remoteIp:$remotePort";
    }

    public function key(): string
    {
        return self::makeKey($this->localIp, $this->localPort, $this->remoteIp, $this->remotePort);
    }

    /** Активное открытие (клиент). */
    public function connect(): void
    {
        $this->state = 'SYN_SENT';
        $this->sendSyn();
    }

    /** Пассивное открытие: на слушающий порт пришёл SYN. */
    public function accept(Tcp $syn): void
    {
        $this->rcvNxt = $syn->seq + 1;
        $this->negotiate($syn);
        $this->peerWindow = $syn->window;
        $this->state = 'SYN_RCVD';
        $this->sendSyn();
    }

    /**
     * Соединение по SYN cookie: SYN не запоминался, а ACK клиента подтвердил cookie (наш начальный
     * номер). Опций, кроме MSS, cookie не хранит — соединение идёт без SACK, масштаба окна и меток времени.
     */
    public function acceptCookie(Tcp $ack, int $peerMss): void
    {
        $this->rcvNxt = $ack->seq;
        $this->peerMss = $peerMss;
        $this->sndNxt = $this->sndMax = $this->iss + 1; // наш SYN/ACK
        $this->synRetransmitted = true; // время в пути по рукопожатию неизвестно
        $this->establish($ack);
    }

    /** Можно ли ещё передавать данные: соединение установлено и приложение его не закрывало. */
    public function canSend(): bool
    {
        return !$this->closing && ($this->state === 'ESTABLISHED' || $this->state === 'CLOSE_WAIT');
    }

    public function send(string $data): void
    {
        if (!$this->canSend()) {
            throw new \LogicException("TCP: отправка данных в состоянии {$this->state}");
        }
        $this->sndBuf .= $data;
        $this->output();
    }

    /** Закрыть передачу: FIN уйдёт после всех данных из буфера. */
    public function close(): void
    {
        if ($this->closing) {
            return;
        }
        $this->closing = true;
        if ($this->state === 'ESTABLISHED') {
            $this->state = 'FIN_WAIT_1';
        } elseif ($this->state === 'CLOSE_WAIT') {
            $this->state = 'LAST_ACK';
        }
        $this->output();
    }

    /** Алгоритм управления перегрузкой и его состояние — для отчётов приложений. */
    public function congestion(): string
    {
        return "{$this->cc->name()}: {$this->cc->describe()}";
    }

    public function receive(Tcp $segment): void
    {
        if ($this->state === 'SYN_SENT') {
            $this->receiveInSynSent($segment);

            return;
        }
        if ($segment->flags & Tcp::RST) {
            if ($segment->seq === $this->rcvNxt) {
                $this->fail('соединение сброшено собеседником (RST)');
            }

            return;
        }
        if ($segment->flags & Tcp::SYN) { // повтор SYN: наш SYN-ACK или ACK на него потерялся
            if ($this->state === 'SYN_RCVD') {
                $this->transmit($this->iss, Tcp::SYN | Tcp::ACK, '', $this->synOptions());
            } else {
                $this->sendAck();
            }

            return;
        }
        if (!($segment->flags & Tcp::ACK)) {
            return;
        }
        if ($this->timestamps && isset($segment->options['ts'])) {
            $this->tsRecent = $segment->options['ts'][0];
        }
        if ($this->state === 'SYN_RCVD') {
            if ($segment->ack !== $this->iss + 1) {
                return;
            }
            $this->establish($segment);
            ($this->onConnected)();
        }
        $this->processAck($segment);
        $immediate = $this->processData($segment);
        $this->output();
        $this->acknowledge($immediate);
    }

    // --- рукопожатие ---------------------------------------------------------------------

    private function receiveInSynSent(Tcp $segment): void
    {
        $ackOk = ($segment->flags & Tcp::ACK) && $segment->ack === $this->iss + 1;
        if ($segment->flags & Tcp::RST) {
            if ($ackOk) {
                $this->fail('соединение отвергнуто (RST): порт закрыт');
            }

            return;
        }
        if (!$ackOk || !($segment->flags & Tcp::SYN)) {
            return;
        }
        $this->rcvNxt = $segment->seq + 1;
        $this->negotiate($segment);
        $this->establish($segment);
        $this->sendAck();
        ($this->onConnected)();
        $this->output();
    }

    /** Опции SYN собеседника: что поддерживают обе стороны, то и действует. */
    private function negotiate(Tcp $syn): void
    {
        $this->peerMss = $syn->options['mss'] ?? self::DEFAULT_MSS;
        $this->sack = $this->settings->sack && ($syn->options['sackOk'] ?? false);
        $this->timestamps = $this->settings->timestamps && isset($syn->options['ts']);
        if ($this->timestamps) {
            $this->tsRecent = $syn->options['ts'][0];
        }
        if ($this->settings->windowScale && isset($syn->options['ws'])) {
            $this->sendScale = min($syn->options['ws'], 14);
            $this->receiveScale = self::WINDOW_SHIFT;
        }
    }

    /** @return array<string, mixed> опции SYN: наш MSS и включённое (в SYN-ACK — только предложенное собеседником) */
    private function synOptions(): array
    {
        $reply = $this->state === 'SYN_RCVD';
        $options = ['mss' => $this->mss];
        if ($reply ? $this->sack : $this->settings->sack) {
            $options['sackOk'] = true;
        }
        if ($reply ? $this->timestamps : $this->settings->timestamps) {
            $options['ts'] = [$this->clock(), $reply ? $this->tsRecent : 0];
        }
        if ($reply ? $this->receiveScale > 0 : $this->settings->windowScale) {
            $options['ws'] = self::WINDOW_SHIFT;
        }

        return $options;
    }

    private function establish(Tcp $segment): void
    {
        $this->state = 'ESTABLISHED';
        $this->sndUna = $segment->ack;
        $this->peerWindow = $segment->window << ($segment->flags & Tcp::SYN ? 0 : $this->sendScale);
        $this->retries = 0;
        if (!$this->synRetransmitted) { // алгоритм Карна: по повторённому SYN время не меряем
            $this->sampleRtt($this->node->sim->now() - $this->synSentAt);
        }
        $this->stopTimer();
    }

    private function sendSyn(): void
    {
        $this->synSentAt = $this->node->sim->now();
        $flags = $this->state === 'SYN_SENT' ? Tcp::SYN : Tcp::SYN | Tcp::ACK;
        $this->transmit($this->iss, $flags, '', $this->synOptions());
        $this->sndNxt = $this->sndMax = $this->iss + 1;
        $this->startTimer();
    }

    // --- подтверждения -------------------------------------------------------------------

    private function processAck(Tcp $segment): void
    {
        $ack = $segment->ack;
        $this->peerWindow = $segment->window << $this->sendScale;
        if ($ack > $this->sndMax) {
            return; // подтверждение того, что ещё не отправлено
        }
        $now = $this->node->sim->now();
        $newlySacked = $this->sack ? $this->updateScoreboard($segment->options['sack'] ?? []) : 0;
        [$rtt, $rate] = $this->deliveredSegments($ack, $now);
        if ($ack > $this->sndUna) {
            $acked = $ack - $this->sndUna;
            $dataAcked = min($acked, $this->unacknowledgedBytes());
            $this->sndBufStart += $dataAcked;
            if ($this->sndBufStart > 65536 && $this->sndBufStart * 2 > strlen($this->sndBuf)) {
                $this->sndBuf = substr($this->sndBuf, $this->sndBufStart);
                $this->sndBufStart = 0;
            }
            $this->sndUna = $ack;
            $this->sndNxt = max($this->sndNxt, $ack);
            $this->highRxt = max($this->highRxt, $ack);
            $this->sacked = array_values(array_filter($this->sacked, static fn(array $r) => $r[1] > $ack));
            $this->retries = 0;
            $this->dupAcks = 0;
            $rtt === null ? $this->updateRto() : $this->sampleRtt($rtt); // продвижение сбрасывает backoff
            if ($this->inRecovery) {
                if ($ack >= $this->recoverPoint) {
                    // выход из восстановления
                    $this->inRecovery = false;
                    $this->cc->onRecoveryExit();
                } elseif (!$this->sack) {
                    $this->retransmitFirst = true; // частичное подтверждение: следующая дыра (NewReno)
                }
            } else {
                $this->cc->onAck($dataAcked, $now, $rtt, $rate, $this->sndMax - $this->sndUna);
            }
            $this->sndUna < $this->sndMax ? $this->startTimer() : $this->stopTimer();
            if ($acked > $dataAcked) {
                $this->onFinAcked();
            }

            return;
        }
        if (!$this->inRecovery && ($rate !== null || $rtt !== null)) {
            $this->cc->onAck(0, $now, $rtt, $rate, $this->sndMax - $this->sndUna); // данные доставлены по SACK
        }
        $duplicate = $ack === $this->sndUna && $this->sndUna < $this->sndMax && $segment->payload === '' && !($segment->flags & Tcp::FIN);
        if (!$duplicate) {
            return;
        }
        $this->dupAcks++;
        $lost = $this->dupAcks >= self::DUP_THRESHOLD
            || ($this->sack && $newlySacked > 0 && $this->sackedSegmentsAbove($this->sndUna) >= self::DUP_THRESHOLD);
        // после потери или таймаута новая реакция — только когда подтверждено отправленное до них (RFC 6582, 4.1)
        if (!$this->inRecovery && $lost && $this->sndUna > $this->recoverPoint) {
            $this->enterRecovery();
        }
    }

    /** Потеря: быстрая ретрансмиссия и восстановление (у Tahoe — повтор всего окна). */
    private function enterRecovery(): void
    {
        $this->cc->onCongestion($this->node->sim->now(), $this->sndMax - $this->sndUna);
        $this->recoverPoint = $this->sndMax;
        if (!$this->cc->fastRecovery()) {
            $this->sndNxt = $this->sndUna;
            $this->sacked = [];
            $this->markRetransmitted($this->sndUna, $this->sndMax);

            return;
        }
        $this->inRecovery = true;
        $this->highRxt = $this->sndUna;
        $this->retransmitFirst = !$this->sack;
    }

    /**
     * Сегменты, подтверждённые ACK или SACK: время в пути последнего не повторённого и скорость доставки.
     *
     * @return array{0: ?float, 1: ?float}
     */
    private function deliveredSegments(int $ack, float $now): array
    {
        $rtt = null;
        $rate = null;
        foreach ($this->inFlight as $seq => $info) {
            if ($info['end'] > $ack && !$this->isSacked($seq, $info['end'])) {
                if ($this->sacked === []) {
                    break; // без SACK подтверждается только начало
                }
                continue;
            }
            unset($this->inFlight[$seq]);
            $this->delivered += $info['end'] - $seq;
            $this->deliveredAt = $now;
            if (!$info['retransmitted']) {
                $rtt = $now - $info['sentAt'];
                $interval = max($now - $info['deliveredAt'], $rtt);
                if ($interval > 0) {
                    $rate = ($this->delivered - $info['delivered']) / $interval;
                }
            }
        }

        return [$rtt, $rate];
    }

    /**
     * @param list<array{0: int, 1: int}> $blocks
     * @return int сколько байт впервые подтверждено через SACK
     */
    private function updateScoreboard(array $blocks): int
    {
        $before = $this->sackedBytes();
        foreach ($blocks as [$left, $right]) {
            if ($right > $this->sndUna && $right <= $this->sndMax && $left < $right) {
                $this->sacked[] = [max($left, $this->sndUna), $right];
            }
        }
        usort($this->sacked, static fn(array $x, array $y) => $x[0] <=> $y[0]);
        $merged = [];
        foreach ($this->sacked as $range) {
            $last = array_key_last($merged);
            if ($last !== null && $range[0] <= $merged[$last][1]) {
                $merged[$last][1] = max($merged[$last][1], $range[1]);
            } else {
                $merged[] = $range;
            }
        }
        $this->sacked = $merged;

        return $this->sackedBytes() - $before;
    }

    private function sackedBytes(): int
    {
        return array_sum(array_map(static fn(array $r) => $r[1] - $r[0], $this->sacked));
    }

    private function sackedSegmentsAbove(int $seq): int
    {
        return intdiv(array_sum(array_map(static fn(array $r) => max(0, $r[1] - max($r[0], $seq)), $this->sacked)), max(1, $this->segmentSize()));
    }

    private function isSacked(int $from, int $to): bool
    {
        foreach ($this->sacked as [$left, $right]) {
            if ($left <= $from && $to <= $right) {
                return true;
            }
        }

        return false;
    }

    /**
     * Оценка данных в сети (RFC 6675): отправленное, кроме подтверждённого через SACK
     * и считающегося потерянным (дыры ниже последнего блока SACK), но ещё не повторённого.
     */
    private function pipe(): int
    {
        $lost = 0;
        $cursor = max($this->sndUna, $this->highRxt);
        foreach ($this->sacked as [$left, $right]) {
            if ($left > $cursor) {
                $lost += $left - $cursor;
            }
            $cursor = max($cursor, $right);
        }

        return max(0, $this->sndMax - $this->sndUna - $this->sackedBytes() - $lost);
    }

    private function onFinAcked(): void
    {
        match ($this->state) {
            'FIN_WAIT_1' => $this->state = 'FIN_WAIT_2',
            'CLOSING' => $this->enterTimeWait(),
            'LAST_ACK' => $this->finish(),
            default => null,
        };
    }

    // --- приём данных ----------------------------------------------------------------------

    /** @return bool подтвердить немедленно: данные не по порядку, заполнена дыра, FIN, дубликат */
    private function processData(Tcp $segment): bool
    {
        $fin = (bool) ($segment->flags & Tcp::FIN);
        $data = $segment->payload;
        $seq = $segment->seq;
        if ($data === '' && !$fin) {
            return false;
        }
        if (!in_array($this->state, ['ESTABLISHED', 'FIN_WAIT_1', 'FIN_WAIT_2'], true)) {
            if ($this->state === 'TIME_WAIT') {
                $this->enterTimeWait(); // FIN собеседника — повтор: наш ACK потерялся
            }

            return true;
        }
        if ($fin) {
            $this->finSequence = $seq + strlen($data);
        }
        if ($seq + strlen($data) <= $this->rcvNxt && $this->finSequence !== $this->rcvNxt) {
            return true; // дубликат: повторяем ожидаемый номер
        }
        if ($seq < $this->rcvNxt) {
            $data = substr($data, $this->rcvNxt - $seq);
            $seq = $this->rcvNxt;
        }
        if ($seq > $this->rcvNxt) {
            // не по порядку: храним до заполнения дыры и сообщаем о нём в SACK
            if (strlen($data) > strlen($this->outOfOrder[$seq] ?? '')) {
                $this->outOfOrder[$seq] = $data;
            }
            $this->lastOutOfOrder = $seq;

            return true;
        }
        $hole = $this->outOfOrder !== [];
        $this->deliver($data);
        if ($hole) {
            ksort($this->outOfOrder);
            foreach ($this->outOfOrder as $start => $stored) {
                if ($start > $this->rcvNxt) {
                    break;
                }
                unset($this->outOfOrder[$start]);
                if ($start + strlen($stored) > $this->rcvNxt) {
                    $this->deliver(substr($stored, $this->rcvNxt - $start));
                }
            }
        }
        if ($this->finSequence !== null && $this->rcvNxt === $this->finSequence) {
            $this->finSequence = null;
            $this->rcvNxt++;
            $this->onFin();

            return true;
        }

        return $hole;
    }

    private function deliver(string $data): void
    {
        if ($data === '') {
            return;
        }
        $this->rcvNxt += strlen($data);
        $this->ackPending++;
        ($this->onData)($data);
    }

    private function onFin(): void
    {
        if ($this->state === 'ESTABLISHED') {
            $this->state = 'CLOSE_WAIT';
            ($this->onEof)();
        } elseif ($this->state === 'FIN_WAIT_1') {
            $this->state = 'CLOSING';
        } elseif ($this->state === 'FIN_WAIT_2') {
            $this->enterTimeWait();
        }
    }

    /** Подтверждение: сразу или отложенно — каждый второй сегмент либо через 40 мс. */
    private function acknowledge(bool $immediate): void
    {
        if ($this->state === 'CLOSED' || ($this->ackPending === 0 && !$immediate)) {
            return;
        }
        if ($immediate || !$this->settings->delayedAck || $this->ackPending >= 2) {
            $this->sendAck();

            return;
        }
        $generation = ++$this->delayedAckTimer;
        $this->node->sim->after(self::DELAYED_ACK, function () use ($generation): void {
            if ($generation === $this->delayedAckTimer && $this->ackPending > 0 && $this->state !== 'CLOSED') {
                $this->sendAck();
            }
        });
    }

    // --- отправка ---------------------------------------------------------------------------

    /** Отправляет всё, что позволяют окна, восстановление после потерь и темп BBR. */
    private function output(): void
    {
        if (!in_array($this->state, self::SENDING_STATES, true)) {
            return;
        }
        while (true) {
            $now = $this->node->sim->now();
            $rate = $this->cc->pacingRate();
            if ($rate !== null && $now < $this->nextSendTime - 1e-12) {
                $this->schedulePacing();

                return;
            }
            $next = $this->nextSegment();
            if ($next === null) {
                return;
            }
            [$seq, $length, $fin] = $next;
            $retransmit = $seq < $this->sndMax;
            $flags = Tcp::ACK | ($fin ? Tcp::FIN : 0) | ($length > 0 && $seq + $length === $this->dataEnd() ? Tcp::PSH : 0);
            $this->transmit($seq, $flags, substr($this->sndBuf, $this->sndBufStart + $seq - $this->sndUna, $length));
            $end = $seq + $length + ($fin ? 1 : 0);
            if ($retransmit) {
                $this->retransmissions++;
                $this->markRetransmitted($seq, $end);
            }
            if ($length > 0) {
                foreach ($this->inFlight as $start => $info) {
                    if ($start > $seq && $start < $seq + $length) {
                        unset($this->inFlight[$start]); // повтор другими границами (после уменьшения MTU)
                    }
                }
                $this->inFlight[$seq] = [
                    'end' => $seq + $length, 'sentAt' => $now, 'delivered' => $this->delivered,
                    'deliveredAt' => $this->deliveredAt > 0 ? $this->deliveredAt : $now, 'retransmitted' => $retransmit,
                ];
                if ($retransmit) {
                    ksort($this->inFlight);
                }
            }
            if ($seq === $this->sndNxt) {
                $this->sndNxt = $end;
            }
            $this->sndMax = max($this->sndMax, $end);
            if (!$this->timerRunning) {
                $this->startTimer();
            }
            if ($rate !== null && $rate > 0) {
                $this->nextSendTime = max($now, $this->nextSendTime) + ($length + $this->headers) / $rate;
            }
            if ($fin) {
                return;
            }
        }
    }

    /** @return ?array{0: int, 1: int, 2: bool} номер, длина и FIN следующего сегмента */
    private function nextSegment(): ?array
    {
        $size = $this->segmentSize();
        $end = $this->dataEnd();
        $cwnd = $this->cc->cwnd;
        // быстрая ретрансмиссия без SACK — первый неподтверждённый сегмент, вне окна
        if ($this->retransmitFirst) {
            $this->retransmitFirst = false;
            if ($this->sndUna < $end) {
                return [$this->sndUna, min($size, $end - $this->sndUna), false];
            }
        }
        // восстановление по SACK: дыры ниже последнего подтверждённого через SACK блока
        if ($this->inRecovery && $this->sack) {
            $cursor = max($this->sndUna, $this->highRxt);
            foreach ($this->sacked as [$left, $right]) {
                if ($cursor < $left) {
                    $length = min($size, $left - $cursor, $end - $cursor);
                    if ($length <= 0 || $this->pipe() + $length > $cwnd) {
                        return null;
                    }
                    $this->highRxt = $cursor + $length;

                    return [$cursor, $length, false];
                }
                $cursor = max($cursor, $right);
            }
        }
        // новые данные (или повтор всего окна после таймаута)
        $seq = $this->sndNxt;
        foreach ($this->sacked as [$left, $right]) {
            if ($left <= $seq && $seq < $right) {
                $seq = $this->sndNxt = $right; // уже доставлено по SACK
            }
        }
        $flight = $this->inRecovery && $this->sack ? $this->pipe() : $seq - $this->sndUna;
        $inflation = $this->inRecovery && !$this->sack ? $this->dupAcks * $this->mss : 0; // NewReno: каждый дубликат — сегмент покинул сеть
        $room = min($cwnd + $inflation - $flight, $this->sndUna + $this->peerWindow - $seq);
        $length = max(0, min($size, $end - $seq, $room));
        foreach ($this->sacked as [$left]) {
            if ($left > $seq) {
                $length = min($length, $left - $seq);
                break;
            }
        }
        $last = $seq + $length === $end;
        $fin = $this->closing && $last && $room > 0;
        if ($length > 0 && $length < $size && !$last) {
            return null; // мелкий сегмент посреди данных: ждём места в окне
        }
        if ($length > 0 && $length < $size && $seq >= $this->sndMax && $this->sndUna < $this->sndMax && $this->settings->nagle && !$this->noDelay && !$this->closing) {
            return null; // Нейгл: хвост меньше сегмента ждёт подтверждения отправленного
        }
        if ($length === 0 && (!$fin || $seq !== $end)) {
            return null;
        }

        return [$seq, $length, $fin];
    }

    /** Номер за последним байтом данных; FIN занимает именно его. */
    private function dataEnd(): int
    {
        return $this->sndUna + $this->unacknowledgedBytes();
    }

    private function unacknowledgedBytes(): int
    {
        return strlen($this->sndBuf) - $this->sndBufStart;
    }

    /** Размер сегмента: MSS обеих сторон и MTU пути минус заголовки и метки времени. */
    private function segmentSize(): int
    {
        $mss = min($this->mss, $this->peerMss, $this->node->pathMtu($this->remoteIp) - $this->headers);

        return max(256, $mss - Tcp::optionsLength($this->timestamps, 0));
    }

    private function schedulePacing(): void
    {
        if ($this->pacingScheduled) {
            return;
        }
        $this->pacingScheduled = true;
        $this->node->sim->at($this->nextSendTime, function (): void {
            $this->pacingScheduled = false;
            $this->output();
        });
    }

    private function markRetransmitted(int $from, int $to): void
    {
        foreach ($this->inFlight as $seq => $info) {
            if ($seq < $to && $info['end'] > $from) {
                $this->inFlight[$seq]['retransmitted'] = true;
            }
        }
    }

    /**
     * ICMP-ошибка о нашем сегменте. Fragmentation needed / Packet Too Big — сегменты уменьшаются
     * и неподтверждённые данные сразу повторяются; недостижимость при установке соединения — отказ.
     */
    public function icmpError(Icmp|Icmp6 $icmp): void
    {
        if ($icmp->nextHopMtu() !== null) {
            // повторяем один раз на каждое уменьшение: на остальные сегменты окна придут такие же ICMP
            $size = $this->segmentSize();
            if ($size < $this->segmentInUse && in_array($this->state, self::SENDING_STATES, true) && $this->sndUna < $this->sndMax) {
                $this->segmentInUse = $size;
                $this->sndNxt = $this->sndUna;
                $this->sacked = [];
                $this->inRecovery = false;
                $this->markRetransmitted($this->sndUna, $this->sndMax);
                $this->output();
            }

            return;
        }
        if ($this->state === 'SYN_SENT' && !$icmp->isTimeExceeded()) {
            $this->fail("ICMP: {$icmp->errorText()}");
        }
    }

    private function sendAck(): void
    {
        $this->transmit($this->sndNxt, Tcp::ACK);
    }

    /** @param array<string, mixed> $options */
    private function transmit(int $seq, int $flags, string $data = '', array $options = []): void
    {
        $ack = 0;
        if ($flags & Tcp::ACK) {
            $ack = $this->rcvNxt;
            $this->ackPending = 0;
            $this->delayedAckTimer++;
        }
        if (!($flags & Tcp::SYN)) {
            if ($this->timestamps) {
                $options['ts'] = [$this->clock(), $this->tsRecent];
            }
            if ($this->sack && $data === '' && $this->outOfOrder !== []) {
                $options['sack'] = $this->sackBlocks();
            }
        }
        $free = max(0, self::RECEIVE_BUFFER - array_sum(array_map('strlen', $this->outOfOrder)));
        // в SYN окно не масштабируется; без масштабирования окно не больше 65535
        $window = min(0xFFFF, $flags & Tcp::SYN ? $free : $free >> $this->receiveScale);
        $this->node->tcpSend($this, new Tcp($this->localPort, $this->remotePort, $seq, $ack, $flags, $window, $data, $options));
    }

    /** @return list<array{0: int, 1: int}> до трёх блоков; первым — блок с последним пришедшим сегментом */
    private function sackBlocks(): array
    {
        ksort($this->outOfOrder);
        $blocks = [];
        foreach ($this->outOfOrder as $start => $data) {
            $last = array_key_last($blocks);
            if ($last !== null && $start <= $blocks[$last][1]) {
                $blocks[$last][1] = max($blocks[$last][1], $start + strlen($data));
            } else {
                $blocks[] = [$start, $start + strlen($data)];
            }
        }
        $recent = $this->lastOutOfOrder;
        usort($blocks, static fn(array $x, array $y) => [!($x[0] <= $recent && $recent < $x[1]), -$x[0]] <=> [!($y[0] <= $recent && $recent < $y[1]), -$y[0]]);

        return array_slice($blocks, 0, 3);
    }

    /** Метка времени TCP — миллисекунды модельного времени. */
    private function clock(): int
    {
        return (int) ($this->node->sim->now() * 1000) + 1;
    }

    // --- таймеры и оценка RTT ------------------------------------------------------------

    private function startTimer(): void
    {
        $generation = ++$this->timer;
        $this->timerRunning = true;
        $this->node->sim->after($this->rto, function () use ($generation): void {
            if ($generation === $this->timer) {
                $this->onTimeout();
            }
        });
    }

    private function stopTimer(): void
    {
        $this->timer++;
        $this->timerRunning = false;
    }

    private function onTimeout(): void
    {
        $this->timerRunning = false;
        if (++$this->retries > self::MAX_RETRIES) {
            $this->fail('таймаут: собеседник не подтверждает данные');

            return;
        }
        $this->retransmissions++;
        $this->rto = min($this->rto * 2, self::MAX_RTO);
        if ($this->state === 'SYN_SENT' || $this->state === 'SYN_RCVD') {
            $this->synRetransmitted = true;
            $this->sendSyn();

            return;
        }
        // таймаут: окно перегрузки — один сегмент, повтор с первого неподтверждённого байта;
        // доставленное по SACK не повторяется (наш получатель от блоков SACK не отказывается)
        $this->cc->onTimeout($this->sndMax - $this->sndUna);
        $this->inRecovery = false;
        $this->recoverPoint = $this->sndMax;
        $this->dupAcks = 0;
        $this->highRxt = $this->sndUna;
        $this->sndNxt = $this->sndUna;
        $this->markRetransmitted($this->sndUna, $this->sndMax);
        $this->output();
        if (!$this->timerRunning) {
            $this->startTimer();
        }
    }

    private function sampleRtt(float $rtt): void
    {
        if ($this->srtt === null) {
            $this->srtt = $rtt;
            $this->rttvar = $rtt / 2;
        } else {
            $this->rttvar = 0.75 * $this->rttvar + 0.25 * abs($this->srtt - $rtt);
            $this->srtt = 0.875 * $this->srtt + 0.125 * $rtt;
        }
        $this->updateRto();
    }

    private function updateRto(): void
    {
        if ($this->srtt !== null) {
            $this->rto = min(max(self::MIN_RTO, $this->srtt + 4 * $this->rttvar), self::MAX_RTO);
        }
    }

    private function enterTimeWait(): void
    {
        $this->state = 'TIME_WAIT';
        $this->stopTimer();
        $generation = $this->timer;
        $this->node->sim->after(self::TIME_WAIT, function () use ($generation): void {
            if ($generation === $this->timer) {
                $this->finish();
            }
        });
    }

    private function finish(): void
    {
        $this->state = 'CLOSED';
        $this->stopTimer();
        $this->node->tcpForget($this);
    }

    /**
     * Соединение исчезает без единого сегмента и без уведомления приложения: узел выключился
     * или приложение бросило попытку соединения. Опоздавшие сегменты собеседника получат RST.
     */
    public function abort(): void
    {
        $this->state = 'CLOSED';
        $this->stopTimer();
        $this->node->tcpForget($this);
    }

    private function fail(string $reason): void
    {
        $this->finish();
        ($this->onError)($reason);
    }
}
