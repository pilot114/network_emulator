<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Proto\BitTorrent;

/**
 * Раздача одного файла на одном узле: куски, блоки, пиры, кто сколько отдал и получил.
 *
 * Скачивание: куски выбираются «сначала редкие» (rarest first), блоки по 16 КБ запрашиваются
 * у пира до PIPELINE штук сразу. Собранный кусок сверяется с SHA-1 из метаданных: не совпал —
 * кусок выбрасывается и качается заново. Когда он сойдётся, его блоки сравниваются с выброшенными
 * («умная блокировка», как в libtorrent): кто прислал отличающийся блок, тот и виноват;
 * после двух таких блоков пир блокируется.
 * В конце (endgame) недостающие блоки просятся у всех, у кого они есть, лишние запросы отменяются.
 *
 * Отдача — tit-for-tat (BEP 3, эталонный клиент): раз в 10 с разблокируются 3 заинтересованных
 * пира, которые больше всех дали нам (сидер — кому больше отдал сам), плюс один случайный —
 * «оптимистичная разблокировка», сменяется раз в 30 с: так новичок получает первые куски.
 */
final class Torrent
{
    public const PIECE_SIZE = 131072;
    public const BLOCK_SIZE = 16384;
    private const PIPELINE = 8;
    private const UPLOAD_SLOTS = 3;
    private const RECHOKE = 10.0;
    private const OPTIMISTIC_ROUNDS = 3;
    private const BAN_AFTER = 2;

    public readonly string $infoHash;
    public readonly int $pieces;
    /** @var list<string> SHA-1 каждого куска (поле pieces словаря info) */
    private array $hashes = [];
    /** @var list<bool> */
    private array $have;
    private int $haveCount;
    /**
     * @var array<int, array{blocks: array<int, string>, senders: array<int, string>}> собираемые куски
     */
    private array $partial = [];
    /** @var array<string, list<TorrentPeer>> «кусок:смещение» → пиры, у которых блок запрошен */
    private array $requested = [];
    /** @var list<TorrentPeer> */
    private array $peers = [];
    /** @var array<string, int> адрес → получено от пира байт */
    private array $downloadedFrom = [];
    /** @var array<string, int> адрес → уличённых испорченных блоков */
    private array $hashFailures = [];
    /** @var array<int, array<int, array{sender: string, data: string}>> блоки кусков, не прошедших проверку */
    private array $suspects = [];
    /** @var array<string, true> */
    public array $banned = [];
    private readonly float $startedAt;
    private bool $endgame = false;
    private bool $finished = false;
    private int $round = 0;
    private ?TorrentPeer $optimistic = null;

    /** @param bool $corrupt клиент с ошибкой: раздаёт испорченные данные */
    public function __construct(
        private readonly TorrentClient $client,
        public readonly string $file,
        public readonly int $size,
        bool $complete,
        public readonly bool $corrupt = false,
    ) {
        $this->pieces = intdiv($size + self::PIECE_SIZE - 1, self::PIECE_SIZE);
        for ($piece = 0; $piece < $this->pieces; $piece++) {
            $this->hashes[] = sha1($this->content($piece, 0, $this->pieceLength($piece)), true);
        }
        // info_hash — SHA-1 bencode-словаря info из метафайла, с хешами всех кусков
        $this->infoHash = sha1(BitTorrent::bencode([
            'length' => $size, 'name' => $file, 'piece length' => self::PIECE_SIZE, 'pieces' => implode('', $this->hashes),
        ]), true);
        $this->have = array_fill(0, $this->pieces, $complete);
        $this->haveCount = $complete ? $this->pieces : 0;
        $this->finished = $complete;
        $this->startedAt = $client->node->sim->now();
        $this->rechokeLoop();
    }

    public function hasPieces(): bool
    {
        return $this->haveCount > 0;
    }

    public function complete(): bool
    {
        return $this->haveCount === $this->pieces;
    }

    public function left(): int
    {
        return max(0, $this->size - $this->haveCount * self::PIECE_SIZE);
    }

    public function bitfield(): string
    {
        $bits = str_repeat("\0", intdiv($this->pieces + 7, 8));
        foreach ($this->have as $piece => $has) {
            if ($has) {
                $bits[$piece >> 3] = chr(ord($bits[$piece >> 3]) | (0x80 >> ($piece & 7)));
            }
        }

        return $bits;
    }

    /** Подключён ли уже пир с этим адресом (повторный анонс не должен плодить соединения). */
    public function connectedTo(string $address): bool
    {
        foreach ($this->peers as $peer) {
            if ($peer->address() === $address) {
                return true;
            }
        }

        return isset($this->banned[$address]);
    }

    public function attach(TorrentPeer $peer): void
    {
        $this->peers[] = $peer;
    }

    public function detach(TorrentPeer $peer): void
    {
        $this->peers = array_values(array_filter($this->peers, static fn(TorrentPeer $other) => $other !== $peer));
        $this->release($peer);
        if ($this->optimistic === $peer) {
            $this->optimistic = null;
        }
        foreach ($this->peers as $other) {
            $this->update($other);
        }
    }

    /** Пир задушил нас или ушёл: его запросы возвращаются в общий пул. */
    public function release(TorrentPeer $peer): void
    {
        foreach ($this->requested as $key => $owners) {
            $owners = array_values(array_filter($owners, static fn(TorrentPeer $p) => $p !== $peer));
            if ($owners === []) {
                unset($this->requested[$key]);
            } else {
                $this->requested[$key] = $owners;
            }
        }
        $peer->outstanding = 0;
    }

    /** У пира появились куски или он снял блокировку: проявить интерес и запросить блоки. */
    public function update(TorrentPeer $peer): void
    {
        if ($this->complete()) {
            return;
        }
        if (!$peer->amInterested && $this->wantsFrom($peer)) {
            $peer->sendInterested();
        }
        while (!$peer->peerChoking && $peer->outstanding < self::PIPELINE && ($block = $this->nextBlock($peer)) !== null) {
            $peer->sendRequest(...$block);
        }
    }

    /** Пир заинтересовался нами: если есть свободный слот отдачи — разблокируем сразу. */
    public function interested(TorrentPeer $peer): void
    {
        $unchoked = count(array_filter($this->peers, static fn(TorrentPeer $p) => !$p->amChoking));
        if ($unchoked < self::UPLOAD_SLOTS + 1) {
            $peer->unchoke();
        }
    }

    public function blockReceived(TorrentPeer $peer, int $piece, int $begin, string $data): void
    {
        $peer->outstanding = max(0, $peer->outstanding - 1);
        $key = "$piece:$begin";
        if (($this->have[$piece] ?? true) || isset($this->partial[$piece]['blocks'][$begin])) {
            return; // уже есть: повтор в endgame
        }
        $this->partial[$piece] ??= ['blocks' => [], 'senders' => []];
        $this->partial[$piece]['blocks'][$begin] = $data;
        $this->partial[$piece]['senders'][$begin] = $peer->address();
        $peer->downloadedRecently += strlen($data);
        $this->downloadedFrom[$peer->address()] = ($this->downloadedFrom[$peer->address()] ?? 0) + strlen($data);
        foreach ($this->requested[$key] ?? [] as $other) {
            if ($other !== $peer) {
                $other->sendCancel($piece, $begin, min(self::BLOCK_SIZE, $this->pieceLength($piece) - $begin)); // endgame
            }
        }
        unset($this->requested[$key]);
        if (array_sum(array_map('strlen', $this->partial[$piece]['blocks'])) >= $this->pieceLength($piece)) {
            $this->verify($piece);
            if ($this->complete()) {
                return;
            }
        }
        foreach ($this->peers as $other) {
            $this->update($other);
        }
    }

    /** Данные блока для отдачи пиру или null, если такого блока у нас нет. */
    public function block(int $piece, int $begin, int $length): ?string
    {
        if (!($this->have[$piece] ?? false) || $begin < 0 || $length < 1 || $length > 2 * self::BLOCK_SIZE || $begin + $length > $this->pieceLength($piece)) {
            return null;
        }
        $data = $this->content($piece, $begin, $length);

        return $this->corrupt ? strrev($data) : $data; // сбойный клиент портит данные
    }

    public function log(string $message): void
    {
        $this->client->node->log("torrent {$this->file}: $message");
    }

    /** Содержимое файла задано формулой — у всех пиров одно и то же. */
    private function content(int $piece, int $begin, int $length): string
    {
        $data = '';
        for ($offset = $begin - $begin % self::BLOCK_SIZE; strlen($data) < $begin % self::BLOCK_SIZE + $length; $offset += self::BLOCK_SIZE) {
            $pattern = sha1("{$this->file}:{$this->size}:$piece:$offset", true);
            $data .= substr(str_repeat($pattern, intdiv(self::BLOCK_SIZE, 20) + 1), 0, self::BLOCK_SIZE);
        }

        return substr($data, $begin % self::BLOCK_SIZE, $length);
    }

    /** Кусок собран: сверка SHA-1. */
    private function verify(int $piece): void
    {
        $blocks = $this->partial[$piece]['blocks'];
        $senders = $this->partial[$piece]['senders'];
        ksort($blocks);
        unset($this->partial[$piece]);
        if (sha1(implode('', $blocks), true) !== $this->hashes[$piece]) {
            $this->log("кусок $piece не прошёл проверку SHA-1 — выброшен, качается заново (присылали: " . implode(', ', array_unique($senders)) . ')');
            foreach ($blocks as $begin => $data) {
                $this->suspects[$piece][$begin] = ['sender' => $senders[$begin], 'data' => $data];
            }

            return;
        }
        // кусок сошёлся: отличающийся от правильного блок из прежней попытки выдаёт виноватого
        foreach ($this->suspects[$piece] ?? [] as $begin => $suspect) {
            if ($suspect['data'] !== $blocks[$begin]) {
                $this->strike($suspect['sender']);
            }
        }
        unset($this->suspects[$piece]);
        $this->have[$piece] = true;
        $this->haveCount++;
        foreach ($this->peers as $other) {
            $other->sendHave($piece);
        }
        if ($this->complete()) {
            $this->finish();
        }
    }

    private function strike(string $address): void
    {
        $this->hashFailures[$address] = ($this->hashFailures[$address] ?? 0) + 1;
        if ($this->hashFailures[$address] < self::BAN_AFTER || isset($this->banned[$address])) {
            return;
        }
        $this->banned[$address] = true;
        $this->log("пир $address заблокирован: прислал испорченных блоков — {$this->hashFailures[$address]}");
        foreach ($this->peers as $peer) {
            if ($peer->address() === $address) {
                $peer->disconnect();
            }
        }
    }

    private function pieceLength(int $piece): int
    {
        return min(self::PIECE_SIZE, $this->size - $piece * self::PIECE_SIZE);
    }

    private function wantsFrom(TorrentPeer $peer): bool
    {
        foreach ($this->have as $piece => $has) {
            if (!$has && $peer->has($piece)) {
                return true;
            }
        }

        return false;
    }

    /** @return array{0: int, 1: int, 2: int}|null кусок, смещение и длина следующего блока */
    private function nextBlock(TorrentPeer $peer): ?array
    {
        // сначала дособираем начатые куски
        foreach ($this->partial as $piece => $state) {
            if ($peer->has($piece) && ($block = $this->freeBlock($piece, $peer, false)) !== null) {
                return $block;
            }
        }
        // новый кусок: самый редкий среди тех, что есть у пира; ничьи — случайно
        $choice = null;
        $rarest = PHP_INT_MAX;
        $ties = 0;
        for ($piece = 0; $piece < $this->pieces; $piece++) {
            if ($this->have[$piece] || isset($this->partial[$piece]) || !$peer->has($piece)) {
                continue;
            }
            $owners = count(array_filter($this->peers, static fn(TorrentPeer $other) => $other->has($piece)));
            if ($owners < $rarest) {
                [$rarest, $ties, $choice] = [$owners, 1, $piece];
            } elseif ($owners === $rarest && $this->client->node->sim->rng->getInt(1, ++$ties) === 1) {
                $choice = $piece;
            }
        }
        if ($choice !== null) {
            $this->partial[$choice] = ['blocks' => [], 'senders' => []];

            return $this->freeBlock($choice, $peer, false);
        }
        // endgame: всё запрошено — просим недостающие блоки и у этого пира
        if (!$this->endgame && $this->partial !== []) {
            $this->endgame = true;
            $this->log('режим endgame: недостающие блоки запрашиваются у всех пиров');
        }
        foreach ($this->partial as $piece => $state) {
            if ($peer->has($piece) && ($block = $this->freeBlock($piece, $peer, true)) !== null) {
                return $block;
            }
        }

        return null;
    }

    /** @return array{0: int, 1: int, 2: int}|null блок куска, ещё не полученный и не запрошенный (в endgame — не у этого пира) */
    private function freeBlock(int $piece, TorrentPeer $peer, bool $duplicate): ?array
    {
        for ($begin = 0; $begin < $this->pieceLength($piece); $begin += self::BLOCK_SIZE) {
            $key = "$piece:$begin";
            $owners = $this->requested[$key] ?? [];
            if (isset($this->partial[$piece]['blocks'][$begin]) || in_array($peer, $owners, true) || ($owners !== [] && !$duplicate)) {
                continue;
            }
            $this->requested[$key][] = $peer;

            return [$piece, $begin, min(self::BLOCK_SIZE, $this->pieceLength($piece) - $begin)];
        }

        return null;
    }

    /** Пересмотр разблокировок (choking): лучшие по обмену и один оптимистичный. */
    private function rechokeLoop(): void
    {
        $this->client->node->sim->after(self::RECHOKE, function (): void {
            $this->rechoke();
            $this->rechokeLoop();
        }, background: true);
    }

    private function rechoke(): void
    {
        $interested = array_values(array_filter($this->peers, static fn(TorrentPeer $p) => $p->peerInterested));
        $seeding = $this->complete();
        usort($interested, static fn(TorrentPeer $a, TorrentPeer $b) => $seeding
            ? $b->uploadedRecently <=> $a->uploadedRecently
            : $b->downloadedRecently <=> $a->downloadedRecently);
        $chosen = array_slice($interested, 0, self::UPLOAD_SLOTS);
        if ($this->round++ % self::OPTIMISTIC_ROUNDS === 0 || $this->optimistic === null || !in_array($this->optimistic, $interested, true)) {
            $candidates = array_values(array_filter($interested, static fn(TorrentPeer $p) => !in_array($p, $chosen, true)));
            $this->optimistic = $candidates === [] ? null : $candidates[$this->client->node->sim->rng->getInt(0, count($candidates) - 1)];
        }
        if ($this->optimistic !== null) {
            $chosen[] = $this->optimistic;
        }
        foreach ($this->peers as $peer) {
            in_array($peer, $chosen, true) ? $peer->unchoke() : $peer->choke();
            $peer->downloadedRecently = $peer->uploadedRecently = 0;
        }
    }

    private function finish(): void
    {
        $this->finished = true;
        arsort($this->downloadedFrom);
        $sources = [];
        foreach ($this->downloadedFrom as $address => $bytes) {
            $sources[] = "$address — " . Format::bytes($bytes);
        }
        $elapsed = $this->client->node->sim->now() - $this->startedAt;
        $extra = array_sum($this->downloadedFrom) > $this->size ? ' (вместе с выброшенными и повторными блоками)' : '';
        $this->log(sprintf('загружено и проверено %s за %.2f с (%s); получено от: %s%s', Format::bytes($this->size), $elapsed, Format::rate($this->size, $elapsed), implode(', ', $sources), $extra));
        foreach ($this->peers as $peer) {
            $peer->sendNotInterested();
        }
    }
}
