<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/** Сообщение RIPv2 (RFC 2453): запрос или ответ со списком маршрутов. */
final class Rip
{
    public const PORT = 520;
    public const GROUP = '224.0.0.9';
    public const REQUEST = 1;
    public const RESPONSE = 2;
    public const INFINITY = 16;
    /** Не больше 25 маршрутов в одном сообщении. */
    public const MAX_ENTRIES = 25;
    private const AFI_INET = 2;

    /** @param list<array{network: int, prefix: int, metric: int}> $entries пусто в запросе — «пришлите всю таблицу» */
    public function __construct(public readonly int $command, public readonly array $entries = [])
    {
    }

    public function encode(): string
    {
        $message = pack('CCn', $this->command, 2, 0);
        if ($this->command === self::REQUEST && $this->entries === []) {
            return $message . pack('nnNNNN', 0, 0, 0, 0, 0, self::INFINITY); // запрос всей таблицы
        }
        foreach ($this->entries as $entry) {
            $message .= pack('nnNNNN', self::AFI_INET, 0, $entry['network'], Ip::mask($entry['prefix']), 0, $entry['metric']);
        }

        return $message;
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 4 || (strlen($data) - 4) % 20 !== 0) {
            throw new \UnexpectedValueException('RIP: некорректная длина сообщения');
        }
        $command = ord($data[0]);
        $entries = [];
        for ($offset = 4; $offset < strlen($data); $offset += 20) {
            $e = unpack('nafi/ntag/Nnetwork/Nmask/Nnexthop/Nmetric', $data, $offset);
            if ($e['afi'] === self::AFI_INET) {
                $entries[] = ['network' => $e['network'], 'prefix' => 32 - (int) log(((~$e['mask']) & 0xFFFFFFFF) + 1, 2), 'metric' => $e['metric']];
            }
        }

        return new self($command, $entries);
    }

    public function describe(): string
    {
        if ($this->command === self::REQUEST) {
            return 'RIPv2 запрос всей таблицы';
        }
        $routes = array_map(static fn(array $e) => long2ip($e['network']) . "/{$e['prefix']} метрика {$e['metric']}", $this->entries);

        return 'RIPv2 ответ: ' . (count($routes) > 4 ? implode(', ', array_slice($routes, 0, 4)) . ' и ещё ' . (count($routes) - 4) : implode(', ', $routes));
    }
}
