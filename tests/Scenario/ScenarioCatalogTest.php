<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tests\Scenario;

use Oleg\NetworkEmulator\PcapngReader;
use Oleg\NetworkEmulator\ScenarioCatalog;
use PHPUnit\Framework\TestCase;

/** Сценарии для веб-интерфейса: имя только из каталога, прогон по первому открытию и после правки, без обрывков дампа. */
final class ScenarioCatalogTest extends TestCase
{
    private string $root;
    private ScenarioCatalog $catalog;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/netemu-catalog-' . bin2hex(random_bytes(4));
        mkdir("$this->root/scenarios", 0777, true);
        mkdir("$this->root/code");
        copy(ScenarioRun::path('15-bgp-hijack'), "$this->root/scenarios/bgp-hijack.json");
        file_put_contents("$this->root/scenarios/broken.json", '{"nodes": []');
        touch("$this->root/code/Emulator.php", time() - 3600);
        $this->catalog = new ScenarioCatalog("$this->root/scenarios", "$this->root/cache", "$this->root/code");
    }

    protected function tearDown(): void
    {
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->root);
    }

    public function testListsScenariosAndRunsThemOnFirstOpen(): void
    {
        // заголовок берётся из about; у описания с ошибкой его нет, и список покажет имя файла
        self::assertSame([
            ['name' => 'bgp-hijack', 'title' => 'BGP: перехват префикса', 'ready' => false],
            ['name' => 'broken', 'title' => null, 'ready' => false],
        ], $this->catalog->list());

        [$network, $dump] = $this->catalog->open('bgp-hijack');

        self::assertSame("$this->root/scenarios/bgp-hijack.json", $network);
        self::assertSame($dump, $this->catalog->dump('bgp-hijack'));
        self::assertNotEmpty(iterator_to_array((new PcapngReader($dump))->packets()));
        self::assertTrue($this->catalog->list()[0]['ready']);
    }

    public function testFreshDumpIsReusedAndEditedScenarioRunsAgain(): void
    {
        [, $dump] = $this->catalog->open('bgp-hijack');
        // новый прогон пишет новый файл и подменяет им старый — по inode видно, был ли прогон
        $inode = fileinode($dump);

        $this->catalog->open('bgp-hijack');
        clearstatcache();
        self::assertSame($inode, fileinode($dump), 'свежий дамп не пересчитывается');

        // описание правили после прогона
        touch($dump, time() - 120);
        touch("$this->root/scenarios/bgp-hijack.json", time() - 60);
        self::assertFalse($this->catalog->list()[0]['ready']);
        $this->catalog->open('bgp-hijack');
        clearstatcache();
        self::assertNotSame($inode, fileinode($dump));
        self::assertTrue($this->catalog->list()[0]['ready']);
    }

    public function testNewerEmulatorCodeMakesDumpStale(): void
    {
        [, $dump] = $this->catalog->open('bgp-hijack');
        touch($dump, time() - 120);
        touch("$this->root/scenarios/bgp-hijack.json", time() - 300);
        touch("$this->root/code/Emulator.php", time() - 60);

        self::assertFalse($this->catalog->list()[0]['ready']);
    }

    public function testOnlyScenariosFromCatalogCanBeOpened(): void
    {
        foreach (['../scenarios/bgp-hijack', '/etc/passwd', 'bgp-hijack.json', 'missing', ''] as $name) {
            try {
                $this->catalog->open($name);
                self::fail("открылся сценарий «{$name}»");
            } catch (\RuntimeException $e) {
                self::assertStringContainsString('не найден', $e->getMessage());
            }
        }
        self::assertDirectoryDoesNotExist("$this->root/cache");
    }

    public function testFailedRunReportsErrorAndLeavesNoPartialDump(): void
    {
        try {
            $this->catalog->open('broken');
            self::fail('сценарий с ошибкой в JSON выполнился');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('broken.json не выполнился', $e->getMessage());
            self::assertStringContainsString('Ошибка:', $e->getMessage());
        }
        self::assertSame([], glob("$this->root/cache/*"));
    }
}
