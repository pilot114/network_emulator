<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Net\IpNode;

/**
 * Просмотр видео по HLS, как в браузерном плеере: плейлист вариантов, затем сегменты
 * по одному keep-alive-соединению. Качество выбирается по скорости загрузки последнего
 * сегмента (ABR), запас буфера — BUFFER_TARGET секунд; если сегмент не успел, видео подвисает.
 */
final class VideoPlayer
{
    /** Запас буфера, с: после стартового рывка сегменты подкачиваются по одному в такт воспроизведению. */
    private const BUFFER_TARGET = 4.0;
    /** Какую долю измеренной скорости может занять битрейт видео. */
    private const SAFETY = 0.8;
    private const VIDEO = '/video/movie/';

    private readonly HttpSession|Http2Session|Http3Session $session;
    private readonly string $scheme;
    private readonly string $protocol;
    private readonly int $segments;
    private readonly float $startedAt;
    /** @var array<string, int> вариант → битрейт, по возрастанию */
    private array $variants = [];
    private int $requested = 0;
    private int $downloaded = 0;
    private ?string $quality = null;
    private float $throughput = 0.0;
    private ?float $playbackStart = null;
    private float $stalledFor = 0.0;
    private int $stalls = 0;
    private int $bytes = 0;
    /** @var array<string, int> */
    private array $segmentsByQuality = [];
    private bool $failed = false;

    /** @param string $version версия HTTP: 1.1, 2 (TLS) или 3 (QUIC) */
    public static function run(IpNode $node, string $host, int $duration, string $version = '1.1'): void
    {
        new self($node, $host, $duration, $version);
    }

    private function __construct(
        private readonly IpNode $node,
        private readonly string $host,
        private readonly int $duration,
        string $version,
    ) {
        $this->scheme = $version === '1.1' ? 'http' : 'https';
        $this->protocol = $version === '1.1' ? '' : " (HTTP/$version)";
        $this->segments = (int) ceil($duration / WebContent::SEGMENT_SECONDS);
        $this->startedAt = $node->sim->now();
        $this->session = HttpClient::session($node, $host, $version, function (string $reason): void {
            $this->failed = true;
            $this->log("ошибка: $reason");
        });
        $this->log("$duration с, сегментов по " . WebContent::SEGMENT_SECONDS . " с: {$this->segments}");
        $this->session->get(self::VIDEO . 'master.m3u8', $this->onPlaylist(...));
    }

    private function onPlaylist(string $status, string $body): void
    {
        preg_match_all('~BANDWIDTH=(\d+)[^\n]*\n([\w-]+)/~', $body, $variants, PREG_SET_ORDER);
        if (!str_starts_with($status, '200') || $variants === []) {
            $this->log("плейлист недоступен: $status");

            return;
        }
        foreach ($variants as [, $bandwidth, $name]) {
            $this->variants[$name] = (int) $bandwidth;
        }
        asort($this->variants);
        $this->requestSegment();
    }

    private function requestSegment(): void
    {
        if ($this->failed) {
            return;
        }
        $quality = array_key_first($this->variants);
        foreach ($this->variants as $name => $bandwidth) {
            if ($bandwidth <= $this->throughput * self::SAFETY) {
                $quality = $name;
            }
        }
        if ($this->quality !== null && $quality !== $this->quality) {
            $this->log(sprintf('качество %s → %s (скорость загрузки %.1f Мбит/с)', $this->quality, $quality, $this->throughput / 1e6));
        }
        $this->quality = $quality;
        $index = $this->requested++;
        $this->session->get(
            self::VIDEO . "$quality/$index.ts",
            fn(string $status, string $body, float $elapsed) => $this->onSegment($quality, $status, strlen($body), $elapsed),
            close: $this->requested === $this->segments,
        );
    }

    private function onSegment(string $quality, string $status, int $bytes, float $elapsed): void
    {
        if (!str_starts_with($status, '200')) {
            $this->log("сегмент недоступен: $status");

            return;
        }
        $now = $this->node->sim->now();
        $this->throughput = $elapsed > 0 ? $bytes * 8 / $elapsed : PHP_FLOAT_MAX;
        $this->bytes += $bytes;
        $this->segmentsByQuality[$quality] = ($this->segmentsByQuality[$quality] ?? 0) + 1;

        // Воспроизведение начинается с первым сегментом; если просмотренное догнало загруженное — подвисание
        $buffered = $this->downloaded * WebContent::SEGMENT_SECONDS;
        if ($this->playbackStart === null) {
            $this->playbackStart = $now;
        } elseif (($played = $now - $this->playbackStart - $this->stalledFor) > $buffered) {
            $this->stalledFor += $played - $buffered;
            $this->stalls++;
        }
        $this->downloaded++;
        if ($this->downloaded === $this->segments) {
            $this->finish();

            return;
        }
        $buffer = $this->downloaded * WebContent::SEGMENT_SECONDS - ($now - $this->playbackStart - $this->stalledFor);
        $this->node->sim->after(max(0.0, $buffer - self::BUFFER_TARGET), $this->requestSegment(...));
    }

    private function finish(): void
    {
        $qualities = [];
        foreach (array_keys($this->variants) as $name) {
            if (isset($this->segmentsByQuality[$name])) {
                $qualities[] = "{$name}×{$this->segmentsByQuality[$name]}";
            }
        }
        $this->log(sprintf(
            'просмотрено %d с, сегменты %s, старт через %.2f с, подвисаний %d (%.2f с), загружено %s, средний битрейт %.2f Мбит/с',
            $this->duration,
            implode(', ', $qualities),
            $this->playbackStart - $this->startedAt,
            $this->stalls,
            $this->stalledFor,
            Format::bytes($this->bytes),
            $this->bytes * 8 / ($this->segments * WebContent::SEGMENT_SECONDS) / 1e6,
        ));
    }

    private function log(string $message): void
    {
        $this->node->log("видео {$this->scheme}://{$this->host}" . self::VIDEO . "{$this->protocol}: $message");
    }
}
