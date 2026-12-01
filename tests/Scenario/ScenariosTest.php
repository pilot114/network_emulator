<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tests\Scenario;

use Oleg\NetworkEmulator\PcapngReader;
use Oleg\NetworkEmulator\Replay;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Каждый сценарий из scenarios/: прогон без ошибок, ожидаемое поведение в журнале приложений,
 * дамп читается веб-интерфейсом без нераспознанных кадров, у сценария есть объяснение (about),
 * а Wireshark (tshark, если установлен) разбирает дамп без ошибок, находит протоколы сценария
 * и по каждому фильтру из подсказок находит кадры.
 */
final class ScenariosTest extends TestCase
{
    /** Важность «ошибка» в экспертной информации Wireshark (PI_ERROR). */
    private const TSHARK_ERROR = 8388608;

    /**
     * Ожидания по сценариям: строки журнала (регулярные выражения) и протоколы, которые должен найти tshark.
     *
     * @return array<string, array{0: list<string>, 1: list<string>}>
     */
    private const EXPECTATIONS = [
        '01-link-failure-static' => [['r1—r3: канал отключён', 'net unreachable', 'r1—r3: канал включён'], ['icmp']],
        '02-vlan-inter-routing' => [['sales1: HTTP GET http://srv/ → 200 OK', 'dev1: traceroute sales2: цель достигнута, хопов: 2'], ['vlan', 'http']],
        '03-dhcp-relay' => [[
            'hq-pc: DHCP: адрес 10\.0\.0\.100/24',
            'branch-pc1: DHCP: адрес 10\.1\.0\.50/24',
            'branch-pc1: HTTP GET http://infra/ → 200 OK',
        ], ['dhcp', 'http']],
        '04-dns-hierarchy' => [[
            'www\.corp\.example A → 10\.10\.0\.80 за 3 запроса \(корень → example → corp\.example\)',
            'www\.corp\.example A — из кэша',
            'nonexistent\.corp\.example A → NXDOMAIN',
        ], ['dns', 'http', 'icmp']],
        '05-broadcast-storm' => [['По протоколам: ARP \d{4,}'], ['arp']],
        '06-stp-redundancy' => [[
            'access1: RSTP: порт eth1 — запасной, блокирован',
            'core1—access1: канал отключён',
            'access1: RSTP: порт eth1 — корневой',
        ], ['stp', 'http']],
        '07-ipv6-dual-stack' => [[
            'pc6: SLAAC: адрес 2001:db8:1::',
            'pc6: traceroute srv: цель достигнута',
            'pc6: Happy Eyeballs: соединение с srv по IPv6',
        ], ['icmpv6', 'http']],
        '08-mtu-pmtud' => [[
            'pc: PMTUD: MTU пути до 2001:db8:2::10 — 1400',
            'packet too big \(MTU 1400\)',
            'pc: HTTP GET http://srv/bytes/300000 → 200 OK',
        ], ['icmp', 'icmpv6', 'http']],
        '09-firewall-stateful' => [[
            'office: HTTP GET http://outsider/ → 200 OK',
            'edge: межсетевой экран: drop echo-request 203\.0\.113\.10 → 10\.0\.1\.10',
            'edge: межсетевой экран: reject TCP 203\.0\.113\.10 → 10\.0\.1\.10',
        ], ['http', 'icmp']],
        '10-pmtud-blackhole' => [[
            'paranoid: межсетевой экран: drop packet-too-big',
            'srv: HTTP: соединение с 10\.1\.0\.10 оборвано: таймаут',
        ], ['http', 'icmp']],
        '11-home-nat' => [[
            'home1: NAT: ICMP 192\.168\.1\.10:\d+ → 198\.51\.100\.2',
            'laptop: ping seedbox: ответ от 203\.0\.113\.10',
            'laptop: traceroute seedbox: цель достигнута',
        ], ['bittorrent', 'icmp']],
        '12-rip-slow-convergence' => [['r3: RIP: маршруты \+10\.4\.0\.0/24', 'r3: RIP: маршруты −10\.1\.0\.0/24'], ['rip']],
        '13-ospf-failover' => [[
            'r2: OSPF: сосед .+ → Down: канал отключён',
            'r1: OSPF: маршруты .*\+10\.4\.0\.0/24 через 172\.16\.0\.10',
            'pc1: ping 10\.4\.0\.10: ответ',
        ], ['ospf']],
        '14-ecmp-ospf' => [['OSPF: сосед .+ → Full', 'pc2: HTTP GET http://srv/bytes/1000000 → 200 OK'], ['ospf', 'http']],
        '15-bgp-hijack' => [[
            'isp3: BGP: лучший путь к 10\.1\.0\.0/24 — AS_PATH 65002 65001',
            // более узкий префикс угонщика побеждает по длинейшему совпадению, пинг до 10.3.0.10 пропадает
            'isp3: BGP: лучший путь к 10\.3\.0\.0/25 — AS_PATH 65002 65001 64666',
            'pc1: ping 10\.3\.0\.10: отправлено 4, получено 0, потери 100%',
        ], ['bgp', 'ospf']],
        '16-bufferbloat' => [[
            'pc1: HTTP GET http://srv1/bytes/3000000 → 200 OK, 3\.0 МБ',
            'pc3: HTTP GET http://srv1/bytes/3000000 → 200 OK, 3\.0 МБ',
            'pc4: ping srv1: отправлено 8, получено 8',
        ], ['http', 'icmp']],
        '17-tcp-congestion' => [[
            'pc-tahoe: HTTP GET http://srv-tahoe/bytes/4000000 → 200 OK, 4\.0 МБ',
            'pc-newreno: HTTP GET http://srv-newreno/bytes/4000000 → 200 OK, 4\.0 МБ',
            'pc-cubic: HTTP GET http://srv-cubic/bytes/4000000 → 200 OK, 4\.0 МБ',
            'pc-bbr: HTTP GET http://srv-bbr/bytes/4000000 → 200 OK, 4\.0 МБ',
        ], ['http']],
        '18-wifi-contention' => [[
            'laptop1: HTTP GET http://srv1/bytes/2000000 → 200 OK',
            'laptop2: HTTP GET http://srv1/bytes/2000000 → 200 OK',
            'phone2: поток с srv1: получено',
        ], ['wlan', 'rtp']],
        '19-voip-quality' => [[
            'home: звонок office: соединено',
            'home: звонок с 10\.1\.0\.10: положили трубку; .*MOS \d\.\d+',
            'mobile: звонок с 10\.1\.0\.10: положили трубку',
        ], ['sip', 'sdp', 'rtp']],
        '20-https-h2-h3' => [[
            'pc: HTTP/2 GET https://web/ → 200 OK',
            'pc: HTTP/3 GET https://web/ → 200 OK',
            'tv: HTTP/3 GET https://web/bytes/2000000 → 200 OK, 2\.0 МБ',
            'pc: видео https://web/video/movie/ \(HTTP/2\): просмотрено 10 с',
        ], ['tls', 'http2', 'quic', 'http3']],
        '21-load-balancer' => [[
            'lb: балансировщик: web1 не прошёл проверку здоровья — выведен из пула',
            'u1: HTTP GET http://lb/bytes/2000000 → 200 OK',
        ], ['http']],
        '22-cdn-anycast' => [[
            'paris: traceroute 192\.0\.2\.53: цель достигнута',
            'dns-eu: DNS: video для 10\.1\.0\.11 → 10\.1\.0\.80 \(ближайший узел\)',
            'edge-eu: CDN: GET /bytes/1000000 от \S+ — HIT',
            'tokyo: HTTP GET http://video/bytes/1000000 → 200 OK',
        ], ['dns', 'http', 'icmp']],
        '23-iptv-multicast' => [[
            'r2: PIM: сосед',
            'PIM: \(10\.1\.0\.10, 239\.1\.1\.1\) не нужен — Prune',
            'tv2: IPTV 239\.1\.1\.1: первый пакет',
        ], ['igmp', 'pim', 'rtp']],
        '24-vpn-gre-ipsec' => [[
            'srv-b: PMTUD: MTU пути до 10\.1\.0\.10 — 1476',
            'srv-c: PMTUD: MTU пути до 10\.1\.0\.10 — 1438',
            'pc-a: HTTP GET http://10\.3\.0\.10/bytes/200000 → 200 OK',
        ], ['gre', 'esp']],
        '25-bittorrent-swarm' => [[
            'carol: torrent distro\.iso: загружено и проверено 4\.0 МБ',
            'кусок \d+ не прошёл проверку SHA-1',
            'пир 10\.2\.0\.14 заблокирован',
            'DHT: запросов \d+, найдено пиров [1-9]',
        ], ['bittorrent', 'http']],
        '26-generated-home' => [['NAT: TCP 192\.168\.\d+\.\d+:\d+ → 198\.51\.100\.\d+', 'HTTP GET \S+ → 200 OK'], ['wlan', 'http', 'mp2t']],
        '27-generated-leaf-spine' => [['OSPF: сосед .+ → Full', 'HTTP GET \S+ → 200 OK'], ['ospf', 'http']],
        '28-generated-multi-as' => [['BGP: сессия с \S+ \(AS \d+, eBGP\) → Established', 'OSPF: сосед .+ → Full'], ['bgp', 'ospf', 'bittorrent']],
    ];

    /** @return array<string, array{string}> */
    public static function scenarios(): array
    {
        $names = ScenarioRun::names();

        return array_combine($names, array_map(static fn(string $name) => [$name], $names));
    }

    public function testEveryScenarioHasExpectations(): void
    {
        self::assertEqualsCanonicalizing(ScenarioRun::names(), array_keys(self::EXPECTATIONS), 'новый сценарий — добавьте ожидания в ScenariosTest::EXPECTATIONS');
    }

    #[DataProvider('scenarios')]
    public function testScenario(string $name): void
    {
        [$patterns, $protocols] = self::EXPECTATIONS[$name] ?? [[], []];
        $run = ScenarioRun::scenario($name);
        try {
            self::assertSame(0, $run->exitCode, "сценарий завершился с ошибкой:\n" . $run->log);
            foreach ($patterns as $pattern) {
                self::assertMatchesRegularExpression("~$pattern~u", $run->log);
            }
            $about = $this->assertReplayable($run);
            $tshark = self::tshark();
            if ($tshark !== null) {
                $this->assertWiresharkAgrees($tshark, $run->dump, $protocols);
                foreach ($about['watch'] as $item) {
                    if ($item['filter'] !== null) {
                        $this->assertFilterMatches($tshark, $run->dump, $item['filter']);
                    }
                }
            }
        } finally {
            $run->remove();
        }
    }

    /**
     * Одинаковый seed — те же кадры в то же модельное время, включая шифротексты TLS и QUIC.
     * Файлы целиком не сравниваются: смещение отметок времени (if_tsoffset) — момент запуска.
     */
    public function testSameSeedGivesSameFrames(): void
    {
        $runs = [ScenarioRun::scenario('20-https-h2-h3'), ScenarioRun::scenario('20-https-h2-h3')];
        try {
            self::assertSame(0, $runs[0]->exitCode);
            [$first, $second] = array_map(static function (ScenarioRun $run): string {
                $hash = hash_init('sha256');
                foreach ((new PcapngReader($run->dump))->packets() as $packet) {
                    hash_update($hash, serialize([$packet['interface'], $packet['time'], $packet['data'], $packet['comment']]));
                }

                return hash_final($hash);
            }, $runs);
            self::assertSame($first, $second);
        } finally {
            array_map(static fn(ScenarioRun $run) => $run->remove(), $runs);
        }
    }

    public function testTsharkIsAvailable(): void
    {
        if (self::tshark() === null) {
            self::markTestSkipped('tshark не установлен: сверка дампов с Wireshark пропущена');
        }
        $this->addToAssertionCount(1);
    }

    /**
     * Веб-интерфейс читает дамп: все кадры на месте и разобраны, объяснение сценария показывается.
     *
     * @return array{title: string, text: list<string>, watch: list<array{at: ?float, text: string, filter: ?string}>}
     */
    private function assertReplayable(ScenarioRun $run): array
    {
        $header = null;
        $frames = 0;
        $last = 0.0;
        $unknown = [];
        $end = null;
        Replay::open($run->network, $run->dump)->stream(static function (array $record) use (&$header, &$frames, &$last, &$unknown, &$end): void {
            if (isset($record['error'])) {
                self::fail("дамп не читается: {$record['error']}");
            }
            $header ??= $record;
            if (isset($record['arrival'])) {
                $frames++;
                $last = max($last, $record['arrival']);
                if ($record['protocol'] === '?') {
                    $unknown[] = $record['text'];
                }
            }
            $end = $record['end'] ?? $end;
        });

        self::assertGreaterThan(0, $frames, 'в дампе нет кадров');
        self::assertSame($frames, $end);
        self::assertSame([], array_slice($unknown, 0, 5), 'кадры, которые не разобрал FrameDescriber');
        $this->assertExplained($header['about'] ?? null, max($last, $header['until'] ?? 0.0));

        return $header['about'];
    }

    /**
     * Сценарий объяснён: заголовок, текст и подсказки «на что смотреть», каждая со временем в пределах записи.
     *
     * @param ?array{title: string, text: list<string>, watch: list<array{at: ?float, text: string}>} $about
     */
    private function assertExplained(?array $about, float $duration): void
    {
        self::assertNotNull($about, 'у сценария нет объяснения about');
        self::assertNotSame([], $about['text'], 'в объяснении нет текста');
        self::assertNotSame([], $about['watch'], 'в объяснении нет подсказок «на что смотреть»');
        foreach ($about['watch'] as $item) {
            if ($item['at'] !== null) {
                self::assertLessThanOrEqual($duration, $item['at'], "подсказка «{$item['text']}» позже конца записи");
            }
        }
    }

    /**
     * Wireshark с проверкой контрольных сумм не находит ошибок нигде, кроме кадров, искажённых
     * помехами или столкновениями (эмулятор отмечает их в комментарии), и видит протоколы сценария.
     *
     * @param list<string> $protocols
     */
    private function assertWiresharkAgrees(string $tshark, string $dump, array $protocols): void
    {
        $command = [
            $tshark, '-r', $dump, '-n',
            '-o', 'ip.check_checksum:TRUE', '-o', 'tcp.check_checksum:TRUE', '-o', 'udp.check_checksum:TRUE',
            '-o', 'rtp.heuristic_rtp:TRUE',
            '-T', 'fields', '-E', 'separator=/t', '-e', 'frame.number', '-e', 'frame.protocols', '-e', '_ws.expert.severity', '-e', 'frame.comment',
        ];
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        $seen = [];
        $errors = [];
        while (($line = fgets($pipes[1])) !== false) {
            [$number, $stack, $severity, $comment] = explode("\t", rtrim($line, "\n")) + ['', '', '', ''];
            foreach (explode(':', $stack) as $protocol) {
                $seen[$protocol] = true;
            }
            $damaged = str_contains($comment, 'искажён помехами') || str_contains($comment, 'разрушен столкновением');
            $failed = str_contains($stack, '_ws.malformed') || in_array((string) self::TSHARK_ERROR, explode(',', $severity), true);
            if ($failed && !$damaged && count($errors) < 5) {
                $errors[] = "кадр №$number: $stack";
            }
        }
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($process), "tshark: $stderr");

        self::assertSame([], $errors, 'Wireshark нашёл ошибки в неповреждённых кадрах');
        foreach ($protocols as $protocol) {
            self::assertArrayHasKey($protocol, $seen, "Wireshark не нашёл в дампе протокол $protocol");
        }
    }

    /** Фильтр отображения из подсказки сценария корректен и находит в дампе хотя бы один кадр. */
    private function assertFilterMatches(string $tshark, string $dump, string $filter): void
    {
        $process = proc_open([$tshark, '-r', $dump, '-n', '-Y', $filter, '-T', 'fields', '-e', 'frame.number'], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        $matched = 0;
        while (($line = fgets($pipes[1])) !== false) {
            $matched += trim($line) !== '' ? 1 : 0;
        }
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($process), "tshark -Y '$filter': $stderr");
        self::assertGreaterThan(0, $matched, "фильтр Wireshark «{$filter}» из подсказки не нашёл ни одного кадра");
    }

    private static function tshark(): ?string
    {
        static $path = false;
        if ($path === false) {
            $found = trim((string) shell_exec('command -v tshark 2>/dev/null'));
            $path = $found === '' ? null : $found;
        }

        return $path;
    }
}
