<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

use Random\Engine\Mt19937;
use Random\Randomizer;

final class Cli
{
    private const USAGE = <<<'TXT'
        Эмулятор сети и сетевой активности

        Использование:
          netemu generate [--topology=random] [--routers=3] [--hosts=6] [--extra-links=1] [--noise=1e-6]
                          [--traffic=8] [--heavy=0.4] [--seed=N] [--out=network.json]
              Сгенерировать сеть и сценарий трафика в JSON (без --out — в stdout).
              --topology: random — случайная магистраль; leaf-spine — фабрика ЦОД (--routers = число leaf);
              multi-as — автономные системы с BGP (--routers = число AS); home — квартиры за NAT с Wi-Fi.
              --noise — наибольшая вероятность искажения бита (BER) медного канала;
              --heavy — доля тяжёлых активностей: скачивание файлов, видео, трансляции, торренты.

          netemu show network.json
              Показать узлы, адреса, каналы, таблицы маршрутизации и сценарий.

          netemu run network.json [--dump=dump.pcapng] [--seed=N] [--quiet]
              Выполнить сценарий: трафик выводится в консоль и пишется в дамп pcapng.
              --seed задаёт реализацию случайных помех и номеров (по умолчанию случайный);
              --quiet — не выводить кадры, только сообщения приложений и итоги.

          netemu web [network.json [dump.pcapng]] [--port=8080]
              Веб-интерфейс: анимация трафика из дампа на схеме сети (http://127.0.0.1:8080).
              После нового run достаточно обновить страницу. Сценарии каталога scenarios
              выбираются в интерфейсе и прогоняются при первом открытии; без файлов доступны только они.

        TXT;

    /** @param list<string> $argv */
    public function run(array $argv): int
    {
        $command = $argv[1] ?? 'help';
        try {
            [$arguments, $options] = $this->parse(array_slice($argv, 2));

            return match ($command) {
                'generate' => $this->generate($arguments, $options),
                'show' => $this->show($arguments, $options),
                'run' => $this->simulate($arguments, $options),
                'web' => $this->web($arguments, $options),
                'help', '--help', '-h' => $this->help(),
                default => throw new \InvalidArgumentException("неизвестная команда «{$command}»"),
            };
        } catch (\InvalidArgumentException $e) {
            fwrite(STDERR, "Ошибка: {$e->getMessage()}\n\n" . self::USAGE);

            return 2;
        } catch (InvalidNetwork | \RuntimeException $e) {
            fwrite(STDERR, "Ошибка: {$e->getMessage()}\n");

            return 1;
        }
    }

    /**
     * @param list<string> $arguments
     * @param array<string, string> $options
     */
    private function generate(array $arguments, array $options): int
    {
        $this->expect($arguments, $options, ['topology', 'routers', 'hosts', 'extra-links', 'noise', 'traffic', 'heavy', 'seed', 'out'], 0);
        $topology = $options['topology'] ?? 'random';
        if (!in_array($topology, Generator::TOPOLOGIES, true)) {
            throw new \InvalidArgumentException('--topology: ожидается одно из значений: ' . implode(', ', Generator::TOPOLOGIES));
        }
        $routers = $this->int($options, 'routers', 3, 1, Generator::MAX_ROUTERS);
        $hosts = $this->int($options, 'hosts', 6, 1, $routers * Generator::MAX_HOSTS_PER_LAN);
        $extraLinks = $this->int($options, 'extra-links', 1, 0, PHP_INT_MAX);
        $noise = $this->float($options, 'noise', 1e-6, 0, 1e-3);
        $traffic = $this->int($options, 'traffic', 8, 0, 10_000);
        $heavy = $this->float($options, 'heavy', 0.4, 0, 1);
        $seed = $this->seed($options);

        $network = (new Generator(new Randomizer(new Mt19937($seed))))->generate($routers, $hosts, $extraLinks, $noise, $traffic, $heavy, $topology);
        $json = json_encode($network, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) . "\n";
        if (!isset($options['out'])) {
            echo $json;
            fwrite(STDERR, "seed: $seed\n");

            return 0;
        }
        if (@file_put_contents($options['out'], $json) === false) {
            throw new \RuntimeException("не удалось записать {$options['out']}");
        }
        fwrite(STDERR, sprintf(
            "Сеть записана в %s: %d узлов, %d каналов, %d действий в сценарии (seed: %d)\n",
            $options['out'],
            count($network['nodes']),
            count($network['links']),
            count($network['traffic']),
            $seed,
        ));

        return 0;
    }

    /**
     * @param list<string> $arguments
     * @param array<string, string> $options
     */
    private function show(array $arguments, array $options): int
    {
        $this->expect($arguments, $options, [], 1);
        $view = new ConsoleView();
        $view->topology(NetworkLoader::fromFile($arguments[0], new Simulation(0)));

        return 0;
    }

    /**
     * @param list<string> $arguments
     * @param array<string, string> $options
     */
    private function simulate(array $arguments, array $options): int
    {
        $this->expect($arguments, $options, ['dump', 'seed', 'quiet'], 1);
        $seed = $this->seed($options);
        $dumpPath = $options['dump'] ?? 'dump.pcapng';
        $quiet = $this->flag($options, 'quiet');

        $view = new ConsoleView(showFrames: !$quiet);
        $sim = new Simulation($seed, $view);
        $network = NetworkLoader::fromFile($arguments[0], $sim); // дамп открываем только после успешной проверки сети
        $sim->dump = new PcapngWriter($dumpPath, $network->links);

        $counts = $network->countByType();
        printf(
            "Сеть %s: маршрутизаторов %d, коммутаторов %d, хостов %d, каналов %d; действий в сценарии: %d; seed: %d\n\n",
            $arguments[0],
            $counts['router'] ?? 0,
            $counts['switch'] ?? 0,
            $counts['host'] ?? 0,
            count($network->links),
            count($network->traffic),
            $seed,
        );
        $network->start($sim);
        try {
            $sim->run($network->until);
        } finally {
            $sim->dump->close();
        }
        $view->summary($sim->now(), $dumpPath);

        return 0;
    }

    /**
     * @param list<string> $arguments
     * @param array<string, string> $options
     */
    private function web(array $arguments, array $options): int
    {
        $this->expect($arguments, $options, ['port'], 0, 2);
        $port = $this->int($options, 'port', 8080, 1, 65535);
        $environment = [];
        if ($arguments !== []) {
            $files = [];
            foreach ([$arguments[0], $arguments[1] ?? 'dump.pcapng'] as $file) {
                $files[] = realpath($file) ?: throw new \RuntimeException("файл $file не найден");
            }
            Replay::open(...$files); // проверяем данные сразу, а не при первом запросе из браузера
            $environment = ['NETEMU_NETWORK' => $files[0], 'NETEMU_DUMP' => $files[1]];
        }

        echo "Веб-интерфейс: http://127.0.0.1:$port  (Ctrl+C — остановить)\n";
        $server = proc_open(
            // Xdebug, если он установлен, замедляет разбор больших дампов в 2–3 раза; серверу он не нужен
            [PHP_BINARY, '-d', 'xdebug.mode=off', '-S', "127.0.0.1:$port", dirname(__DIR__) . '/web/router.php'],
            [STDIN, STDOUT, STDERR],
            $pipes,
            null,
            // пустые значения перекрывают пути, оставшиеся в окружении от другого запуска
            $environment + ['NETEMU_NETWORK' => '', 'NETEMU_DUMP' => ''] + getenv(),
        );
        if ($server === false) {
            throw new \RuntimeException('не удалось запустить встроенный веб-сервер PHP');
        }

        return proc_close($server);
    }

    private function help(): int
    {
        echo self::USAGE;

        return 0;
    }

    /**
     * @param list<string> $argv
     * @return array{0: list<string>, 1: array<string, string>}
     */
    private function parse(array $argv): array
    {
        $arguments = $options = [];
        foreach ($argv as $arg) {
            if (!str_starts_with($arg, '--')) {
                $arguments[] = $arg;
                continue;
            }
            if (!preg_match('/^--([a-z-]+)(?:=(.*))?$/s', $arg, $m)) {
                throw new \InvalidArgumentException("некорректная опция «{$arg}»");
            }
            $options[$m[1]] = $m[2] ?? ''; // флаг без значения
        }

        return [$arguments, $options];
    }

    /**
     * @param list<string> $arguments
     * @param array<string, string> $options
     * @param list<string> $allowed
     */
    private function expect(array $arguments, array $options, array $allowed, int $minArguments, ?int $maxArguments = null): void
    {
        if (count($arguments) > ($maxArguments ?? $minArguments)) {
            throw new \InvalidArgumentException('лишние аргументы');
        }
        if (count($arguments) < $minArguments) {
            throw new \InvalidArgumentException('укажите файл с описанием сети');
        }
        foreach (array_keys($options) as $name) {
            if (!in_array($name, $allowed, true)) {
                throw new \InvalidArgumentException("неизвестная опция --{$name}");
            }
        }
    }

    /** @param array<string, string> $options */
    private function int(array $options, string $name, int $default, int $min, int $max): int
    {
        if (!isset($options[$name])) {
            return $default;
        }
        $value = filter_var($options[$name], FILTER_VALIDATE_INT, ['options' => ['min_range' => $min, 'max_range' => $max]]);
        if ($value === false) {
            throw new \InvalidArgumentException("--{$name}: ожидается целое число от {$min} до {$max}");
        }

        return $value;
    }

    /** @param array<string, string> $options */
    private function float(array $options, string $name, float $default, float $min, float $max): float
    {
        if (!isset($options[$name])) {
            return $default;
        }
        $value = filter_var($options[$name], FILTER_VALIDATE_FLOAT);
        if ($value === false || $value < $min || $value > $max) {
            throw new \InvalidArgumentException("--{$name}: ожидается число от {$min} до {$max}");
        }

        return $value;
    }

    /** @param array<string, string> $options */
    private function flag(array $options, string $name): bool
    {
        if (isset($options[$name]) && $options[$name] !== '') {
            throw new \InvalidArgumentException("--{$name} не принимает значения");
        }

        return isset($options[$name]);
    }

    /** @param array<string, string> $options */
    private function seed(array $options): int
    {
        return $this->int($options, 'seed', random_int(0, 0x7FFFFFFF), 0, PHP_INT_MAX);
    }
}
