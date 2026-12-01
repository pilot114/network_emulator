<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Net\IpNode;

/**
 * Узел CDN (кэширующий обратный прокси) на порту 80: ответ из кэша (HIT) или с сервера-источника
 * (MISS) с сохранением на TTL. Ближайший к клиенту узел выбирает DNS (запись geo): так первый
 * запрос региона идёт к источнику, а остальные обслуживаются рядом.
 */
final class CdnEdge
{
    private const TTL = 60.0;

    /** @var array<string, array{status: string, body: string, expires: float}> */
    private array $cache = [];
    /** @var array<string, list<\Closure>> путь → ответы, ждущие загрузки с источника */
    private array $waiting = [];

    public static function install(IpNode $node, string $origin): void
    {
        $edge = new self($node, $origin);
        HttpFrontend::listen($node, 80, $edge->handle(...));
    }

    private function __construct(private readonly IpNode $node, private readonly string $origin)
    {
    }

    private function handle(string $path, string $client, \Closure $respond): void
    {
        $cached = $this->cache[$path] ?? null;
        if ($cached !== null && $cached['expires'] > $this->node->sim->now()) {
            $this->node->log("CDN: GET $path от $client — HIT, " . Format::bytes(strlen($cached['body'])));
            $respond($cached['status'], $cached['body'], ['X-Cache' => 'HIT']);

            return;
        }
        if (isset($this->waiting[$path])) {
            $this->waiting[$path][] = $respond; // тот же объект уже грузится — ждём его, а не идём к источнику снова

            return;
        }
        $this->waiting[$path] = [$respond];
        $this->node->log("CDN: GET $path от $client — MISS, запрос к источнику {$this->origin}");
        $session = new HttpSession($this->node, $this->origin, 80, function (string $reason) use ($path): void {
            foreach ($this->waiting[$path] as $waiting) {
                $waiting('502 Bad Gateway', "origin failed: $reason\n", ['X-Cache' => 'MISS']);
            }
            unset($this->waiting[$path]);
        });
        $session->get($path, function (string $status, string $body) use ($path): void {
            if (str_starts_with($status, '200')) {
                $this->cache[$path] = ['status' => $status, 'body' => $body, 'expires' => $this->node->sim->now() + self::TTL];
            }
            foreach ($this->waiting[$path] as $waiting) {
                $waiting($status, $body, ['X-Cache' => 'MISS']);
            }
            unset($this->waiting[$path]);
        }, close: true);
    }
}
