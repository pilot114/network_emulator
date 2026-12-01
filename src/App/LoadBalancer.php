<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\App;

use Oleg\NetworkEmulator\Format;
use Oleg\NetworkEmulator\Net\IpNode;

/**
 * Балансировщик нагрузки HTTP (L7, обратный прокси) на порту 80: каждый запрос клиента уходит
 * одному из серверов пула — по кругу (round robin) или тому, у кого меньше незавершённых
 * запросов (least connections). Проверка здоровья: GET / к каждому серверу раз в 2 с;
 * не ответивший за секунду сервер выводится из пула, ответивший снова — возвращается.
 */
final class LoadBalancer
{
    public const POLICIES = ['round_robin', 'least_conn'];
    private const HEALTH_INTERVAL = 2.0;
    private const HEALTH_TIMEOUT = 1.0;

    /** @var array<string, array{healthy: bool, active: int, served: int}> */
    private array $backends = [];
    private int $next = 0;

    /** @param list<string> $backends имена или адреса серверов */
    public static function install(IpNode $node, array $backends, string $policy): void
    {
        $balancer = new self($node, $backends, $policy);
        HttpFrontend::listen($node, 80, $balancer->handle(...));
        $node->onBoot($balancer->healthLoop(...));
    }

    /** @param list<string> $backends */
    private function __construct(private readonly IpNode $node, array $backends, private readonly string $policy)
    {
        foreach ($backends as $backend) {
            $this->backends[$backend] = ['healthy' => true, 'active' => 0, 'served' => 0];
        }
    }

    private function handle(string $path, string $client, \Closure $respond): void
    {
        $backend = $this->choose();
        if ($backend === null) {
            $this->node->log("балансировщик: GET $path от $client — нет здоровых серверов, 503");
            $respond('503 Service Unavailable', "no healthy backends\n", []);

            return;
        }
        $this->backends[$backend]['active']++;
        $session = new HttpSession($this->node, $backend, 80, function (string $reason) use ($backend, $path, $respond): void {
            $this->backends[$backend]['active']--;
            $this->node->log("балансировщик: $backend не ответил на GET $path ($reason) — 502");
            $respond('502 Bad Gateway', "backend failed\n", ['X-Backend' => $backend]);
        });
        $session->get($path, function (string $status, string $body) use ($backend, $path, $client, $respond): void {
            $this->backends[$backend]['active']--;
            $this->backends[$backend]['served']++;
            $this->node->log(sprintf('балансировщик: GET %s от %s → %s (%s, обслужил %d), %s', $path, $client, $backend, $this->policy === 'round_robin' ? 'по кругу' : 'меньше всего запросов', $this->backends[$backend]['served'], Format::bytes(strlen($body))));
            $respond($status, $body, ['X-Backend' => $backend]);
        }, close: true);
    }

    private function choose(): ?string
    {
        $healthy = array_keys(array_filter($this->backends, static fn(array $b) => $b['healthy']));
        if ($healthy === []) {
            return null;
        }
        if ($this->policy === 'least_conn') {
            // при равенстве — кто обслужил меньше: нагрузка расходится по пулу
            usort($healthy, fn(string $a, string $b) => [$this->backends[$a]['active'], $this->backends[$a]['served']] <=> [$this->backends[$b]['active'], $this->backends[$b]['served']]);

            return $healthy[0];
        }

        return $healthy[$this->next++ % count($healthy)];
    }

    private function healthLoop(): void
    {
        foreach (array_keys($this->backends) as $backend) {
            $check = new \stdClass(); // у каждой проверки свой флаг ответа
            $check->answered = false;
            $result = function (bool $healthy) use ($backend, $check): void {
                if (!$check->answered) {
                    $check->answered = true;
                    $this->health($backend, $healthy);
                }
            };
            $session = new HttpSession($this->node, $backend, 80, static fn() => $result(false));
            $session->get('/', static fn(string $status) => $result(str_starts_with($status, '200')), close: true);
            // ответ дольше HEALTH_TIMEOUT — сервер считается недоступным
            $this->node->sim->after(self::HEALTH_TIMEOUT, static fn() => $result(false), background: true);
        }
        $this->node->sim->after(self::HEALTH_INTERVAL, $this->healthLoop(...), background: true);
    }

    private function health(string $backend, bool $healthy): void
    {
        if ($this->backends[$backend]['healthy'] !== $healthy) {
            $this->backends[$backend]['healthy'] = $healthy;
            $this->node->log("балансировщик: $backend " . ($healthy ? 'снова в пуле' : 'не прошёл проверку здоровья — выведен из пула'));
        }
    }
}
