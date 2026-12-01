<?php

declare(strict_types=1);

/**
 * Маршрутизатор встроенного сервера PHP для `bin/netemu web`.
 * Отдаёт только статические файлы интерфейса, /api/sources (что можно открыть), /api/replay (сеть и кадры)
 * и /api/frame (байты кадра). Источник — файлы из командной строки (пути в окружении) или сценарий
 * каталога scenarios, выбранный параметром ?scenario=имя.
 */

use Oleg\NetworkEmulator\PcapngReader;
use Oleg\NetworkEmulator\Replay;
use Oleg\NetworkEmulator\ScenarioCatalog;

require __DIR__ . '/../vendor/autoload.php';

const ASSETS = [
    '/' => ['index.html', 'text/html; charset=utf-8'],
    '/app.js' => ['app.js', 'text/javascript; charset=utf-8'],
    '/style.css' => ['style.css', 'text/css; charset=utf-8'],
];

header('X-Content-Type-Options: nosniff');

// Сервер слушает только 127.0.0.1; проверка Host не даёт чужим страницам читать данные через DNS rebinding
$port = $_SERVER['SERVER_PORT'] ?? '';
if (!in_array($_SERVER['HTTP_HOST'] ?? '', ["127.0.0.1:$port", "localhost:$port"], true)) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Откройте интерфейс по адресу http://127.0.0.1:$port\n";

    return true;
}

$path = (string) parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);

$network = getenv('NETEMU_NETWORK') ?: null;
$dump = getenv('NETEMU_DUMP') ?: null;
$scenario = $_GET['scenario'] ?? null;
$catalog = new ScenarioCatalog(dirname(__DIR__) . '/scenarios', dirname(__DIR__) . '/var/scenarios');
$flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR;

if (str_starts_with($path, '/api/') && $path !== '/api/sources' && !is_string($scenario) && $network === null) {
    fail(400, 'выберите сценарий');

    return true;
}

// Файлы из командной строки (если заданы) и сценарии; ready — дамп сценария готов, прогон не нужен
if ($path === '/api/sources') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    $own = $network === null ? null : ['network' => basename($network), 'dump' => basename((string) $dump)];
    echo json_encode(['own' => $own, 'scenarios' => $catalog->list()], $flags);

    return true;
}

// Сеть и кадры потоком NDJSON: заголовок с топологией, по строке на кадр, в конце {"end": N} или {"error": ...}
if ($path === '/api/replay') {
    try {
        $replay = Replay::open(...(is_string($scenario) ? $catalog->open($scenario) : [$network, $dump]));
    } catch (RuntimeException $e) {
        fail(422, $e->getMessage());

        return true;
    }
    header('Content-Type: application/x-ndjson; charset=utf-8');
    header('Cache-Control: no-store');
    while (ob_get_level() > 0) {
        ob_end_flush();
    }
    $lines = 0;
    $replay->stream(static function (array $record) use ($flags, &$lines): void {
        echo json_encode($record, $flags), "\n";
        if (++$lines % 2000 === 0) {
            flush();
        }
    });

    return true;
}

// Байты одного кадра по смещению; version защищает от чтения перезаписанного дампа
if ($path === '/api/frame') {
    $offset = filter_var($_GET['offset'] ?? null, FILTER_VALIDATE_INT);
    $length = filter_var($_GET['length'] ?? null, FILTER_VALIDATE_INT);
    try {
        $reader = new PcapngReader(is_string($scenario) ? $catalog->dump($scenario) : $dump);
        if ($reader->version() !== ($_GET['version'] ?? null)) {
            fail(409, 'дамп перезаписан новым прогоном — обновите страницу');

            return true;
        }
        $bytes = $reader->bytes($offset === false ? -1 : $offset, $length === false ? 0 : $length);
    } catch (RuntimeException $e) {
        fail(400, $e->getMessage());

        return true;
    }
    header('Content-Type: application/octet-stream');
    header('Cache-Control: no-store');
    echo $bytes;

    return true;
}

if (isset(ASSETS[$path])) {
    [$file, $type] = ASSETS[$path];
    header("Content-Type: $type");
    header('Cache-Control: no-cache');
    readfile(__DIR__ . "/$file");

    return true;
}

http_response_code(404);
header('Content-Type: text/plain; charset=utf-8');
echo "Не найдено\n";

return true;

function fail(int $status, string $message): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode(['error' => $message], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
}
