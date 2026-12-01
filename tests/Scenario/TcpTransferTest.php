<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tests\Scenario;

use Oleg\NetworkEmulator\App\HttpClient;
use Oleg\NetworkEmulator\Net\IpNode;
use Oleg\NetworkEmulator\NetworkLoader;
use Oleg\NetworkEmulator\PcapngReader;
use Oleg\NetworkEmulator\PcapngWriter;
use Oleg\NetworkEmulator\Simulation;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Надёжность TCP: файл через канал с помехами и короткой очередью приходит байт в байт
 * при любом алгоритме перегрузки и наборе опций — потери восстанавливаются, порядок сохраняется.
 */
final class TcpTransferTest extends TestCase
{
    private const SIZE = 600_000;
    /** Содержимое /bytes/N тестового веб-сервера. */
    private const PATTERN = "network emulator payload 0123456789\n";

    /** @return array<string, array{array<string, mixed>}> */
    public static function settings(): array
    {
        return [
            'Tahoe' => [['congestion' => 'tahoe']],
            'NewReno с SACK' => [['congestion' => 'newreno']],
            'NewReno без SACK' => [['congestion' => 'newreno', 'sack' => false]],
            'CUBIC' => [['congestion' => 'cubic']],
            'CUBIC без отметок времени и масштаба окна' => [['congestion' => 'cubic', 'timestamps' => false, 'window_scale' => false]],
            'BBR' => [['congestion' => 'bbr']],
            'CUBIC без Nagle и отложенных ACK' => [['congestion' => 'cubic', 'nagle' => false, 'delayed_ack' => false]],
        ];
    }

    /** @param array<string, mixed> $tcp */
    #[DataProvider('settings')]
    public function testFileSurvivesLossyLink(array $tcp): void
    {
        $network = tempnam(sys_get_temp_dir(), 'netemu-net-');
        $dump = tempnam(sys_get_temp_dir(), 'netemu-dump-');
        try {
            file_put_contents($network, json_encode([
                'nodes' => [
                    // хосты в одной подсети: шлюз обязателен, но не используется
                    ['name' => 'client', 'type' => 'host', 'gateway' => '10.0.0.1', 'tcp' => $tcp],
                    ['name' => 'srv', 'type' => 'host', 'gateway' => '10.0.0.2', 'services' => ['http'], 'tcp' => $tcp],
                ],
                'links' => [[
                    'a' => 'client', 'a_ip' => '10.0.0.2/24', 'b' => 'srv', 'b_ip' => '10.0.0.1/24', 'medium' => 'copper',
                    // ~2% кадров искажаются, очередь в 20 кадров меньше произведения скорости на задержку
                    'bandwidth_mbps' => 20, 'delay_ms' => 10, 'noise' => 2e-6, 'queue_limit' => 20,
                ]],
                'traffic' => [],
            ], JSON_THROW_ON_ERROR));

            $sim = new Simulation(11);
            $loaded = NetworkLoader::fromFile($network, $sim);
            $sim->dump = new PcapngWriter($dump, $loaded->links);
            $loaded->start($sim);
            $client = $loaded->nodes['client'];
            self::assertInstanceOf(IpNode::class, $client);

            $result = null;
            $sim->at(0.5, static function () use ($client, &$result): void {
                $session = HttpClient::session($client, '10.0.0.1', '1.1', static function (string $reason) use (&$result): void {
                    $result = ['error' => $reason];
                });
                $session->get('/bytes/' . self::SIZE, static function (string $status, string $body, float $elapsed) use (&$result): void {
                    $result = ['status' => $status, 'body' => $body, 'elapsed' => $elapsed];
                }, close: true);
            });
            $sim->run(120);
            $sim->dump->close();

            self::assertIsArray($result, 'загрузка не завершилась за 120 с модельного времени');
            self::assertArrayNotHasKey('error', $result, (string) ($result['error'] ?? ''));
            self::assertSame('200 OK', $result['status']);
            self::assertSame(self::SIZE, strlen($result['body']));
            self::assertTrue($result['body'] === substr(str_repeat(self::PATTERN, intdiv(self::SIZE, strlen(self::PATTERN)) + 1), 0, self::SIZE), 'тело ответа искажено');

            // проверка имеет смысл, только если потери действительно были
            $damaged = 0;
            $dropped = 0;
            foreach ((new PcapngReader($dump))->packets() as $packet) {
                $comment = PcapngWriter::parseComment($packet['comment'] ?? '');
                $damaged += (int) ($comment['bit'] !== null);
                $dropped += (int) ($comment['dropped'] !== null);
            }
            self::assertGreaterThan(0, $damaged, 'помехи не исказили ни одного кадра');
            self::assertGreaterThan(0, $damaged + $dropped);
        } finally {
            @unlink($network);
            @unlink($dump);
        }
    }
}
