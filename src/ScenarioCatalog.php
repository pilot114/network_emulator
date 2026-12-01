<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator;

/**
 * Сценарии каталога scenarios для веб-интерфейса, по порядку имён файлов — от простых к сложным.
 * Дамп сценария получается прогоном `netemu run` при первом открытии и хранится в каталоге кэша;
 * прогон повторяется, когда описание сценария или код эмулятора новее дампа.
 */
final class ScenarioCatalog
{
    /** Один seed для всех прогонов: картина воспроизводима и совпадает с объяснением сценария (about). */
    public const SEED = 7;

    public function __construct(
        private readonly string $scenarios,
        private readonly string $cache,
        /** Каталог с кодом эмулятора: дамп старше кода мог быть записан иначе. */
        private readonly string $code = __DIR__,
    ) {
    }

    /**
     * @return list<array{name: string, title: ?string, ready: bool}> title — заголовок из about;
     *         ready — дамп есть и свежий, открывать его прогон не нужно
     */
    public function list(): array
    {
        $code = $this->newestCode();

        return array_map(fn(string $name) => [
            'name' => $name,
            'title' => $this->title($name),
            'ready' => $this->fresh($name, $code),
        ], $this->names());
    }

    /**
     * Описание сети и свежий дамп сценария; при необходимости сценарий прогоняется (несколько секунд).
     *
     * @return array{string, string}
     */
    public function open(string $name): array
    {
        $dump = $this->dump($name);
        if (!$this->fresh($name, $this->newestCode())) {
            $this->simulate($this->network($name), $dump);
        }

        return [$this->network($name), $dump];
    }

    /** Путь к дампу сценария без прогона — для чтения байтов кадров уже открытого сценария. */
    public function dump(string $name): string
    {
        $this->network($name);

        return "$this->cache/$name.pcapng";
    }

    /** @return list<string> */
    private function names(): array
    {
        $names = array_map(static fn(string $file) => basename($file, '.json'), glob("$this->scenarios/*.json") ?: []);
        sort($names);

        return $names;
    }

    /** Имя сценария приходит из запроса: принимаются только сценарии из списка, никаких путей. */
    private function network(string $name): string
    {
        if (!in_array($name, $this->names(), true)) {
            throw new \RuntimeException("сценарий «{$name}» не найден в каталоге scenarios");
        }

        return "$this->scenarios/$name.json";
    }

    /** Заголовок для списка; описание целиком проверяет загрузчик при прогоне. */
    private function title(string $name): ?string
    {
        $data = json_decode((string) file_get_contents("$this->scenarios/$name.json"), true);
        $title = is_array($data) ? $data['about']['title'] ?? null : null;

        return is_string($title) && trim($title) !== '' ? trim($title) : null;
    }

    private function fresh(string $name, int $code): bool
    {
        clearstatcache();
        $dump = "$this->cache/$name.pcapng";

        return is_file($dump) && filemtime($dump) >= max(filemtime("$this->scenarios/$name.json"), $code);
    }

    private function newestCode(): int
    {
        $newest = 0;
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->code, \FilesystemIterator::SKIP_DOTS));
        foreach ($files as $file) {
            $newest = max($newest, $file->getMTime());
        }

        return $newest;
    }

    /** Прогон в отдельном процессе: память и ошибки сценария не задевают сервер; дамп появляется целиком или никак. */
    private function simulate(string $network, string $dump): void
    {
        if (!is_dir($this->cache) && !mkdir($this->cache, 0777, true) && !is_dir($this->cache)) {
            throw new \RuntimeException("не удалось создать каталог {$this->cache}");
        }
        $partial = tempnam($this->cache, 'run-');
        if ($partial === false) {
            throw new \RuntimeException("не удалось создать временный файл в {$this->cache}");
        }
        $process = proc_open(
            [PHP_BINARY, '-d', 'xdebug.mode=off', dirname(__DIR__) . '/bin/netemu', 'run', $network, "--dump=$partial", '--seed=' . self::SEED, '--quiet'],
            [0 => ['null'], 1 => ['null'], 2 => ['pipe', 'w']],
            $pipes,
        );
        if ($process === false) {
            @unlink($partial);
            throw new \RuntimeException('не удалось запустить моделирование');
        }
        $errors = trim((string) stream_get_contents($pipes[2]));
        fclose($pipes[2]);
        if (proc_close($process) !== 0 || !rename($partial, $dump)) {
            @unlink($partial);
            throw new \RuntimeException('сценарий ' . basename($network) . ' не выполнился' . ($errors === '' ? '' : ": $errors"));
        }
    }
}
