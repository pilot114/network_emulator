<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tests\Scenario;

use Oleg\NetworkEmulator\Cli;
use Oleg\NetworkEmulator\ScenarioCatalog;

/** Прогон сценария через `netemu run --quiet` в этом же процессе: журнал приложений и дамп во временном файле. */
final class ScenarioRun
{
    /** Тот же seed, что у веб-интерфейса: проверяется ровно то, что видит пользователь. */
    public const SEED = ScenarioCatalog::SEED;

    public readonly string $log;
    public readonly int $exitCode;

    private function __construct(public readonly string $network, public readonly string $dump)
    {
        ob_start();
        try {
            $this->exitCode = (new Cli())->run(['netemu', 'run', $network, "--dump=$dump", '--seed=' . self::SEED, '--quiet']);
        } finally {
            $this->log = preg_replace('/\e\[[\d;]*m/', '', (string) ob_get_clean());
        }
    }

    public static function scenario(string $name): self
    {
        return new self(self::path($name), self::temporaryDump());
    }

    public static function path(string $name): string
    {
        return dirname(__DIR__, 2) . "/scenarios/$name.json";
    }

    /** @return list<string> имена всех сценариев каталога scenarios */
    public static function names(): array
    {
        return array_map(static fn(string $file) => basename($file, '.json'), glob(dirname(__DIR__, 2) . '/scenarios/*.json'));
    }

    public function remove(): void
    {
        if (is_file($this->dump)) {
            unlink($this->dump);
        }
    }

    private static function temporaryDump(): string
    {
        $file = tempnam(sys_get_temp_dir(), 'netemu-test-');
        if ($file === false) {
            throw new \RuntimeException('не удалось создать временный файл для дампа');
        }

        return $file;
    }
}
