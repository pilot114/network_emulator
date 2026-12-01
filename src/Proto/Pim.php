<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Proto;

/**
 * PIMv2 для плотного режима (RFC 3973): Hello, Join/Prune, Graft, Graft-Ack.
 * В Join/Prune и Graft — одна группа и один источник.
 */
final class Pim
{
    public const PROTOCOL = 103;
    public const ALL_ROUTERS = '224.0.0.13';
    public const HELLO = 0;
    public const JOIN_PRUNE = 3;
    public const GRAFT = 6;
    public const GRAFT_ACK = 7;
    private const NAMES = [0 => 'Hello', 3 => 'Join/Prune', 6 => 'Graft', 7 => 'Graft-Ack'];

    /**
     * @param ?string $upstream сосед, которому адресовано сообщение (Join/Prune, Graft)
     * @param bool $prune true — источник в списке отсечения (prune), false — в списке присоединения
     */
    public function __construct(
        public readonly int $type,
        public readonly ?string $upstream = null,
        public readonly ?string $group = null,
        public readonly ?string $source = null,
        public readonly bool $prune = false,
        public readonly int $holdtime = 105,
    ) {
    }

    public function encode(): string
    {
        if ($this->type === self::HELLO) {
            $body = pack('nnn', 1, 2, $this->holdtime); // опция Holdtime
        } else {
            $source = pack('CCCC', 1, 0, 0x04, 32) . inet_pton($this->source); // флаг S: дерево источника
            $body = pack('CC', 1, 0) . inet_pton($this->upstream) . pack('CCn', 0, 1, $this->holdtime)
                . pack('CCCC', 1, 0, 0, 32) . inet_pton($this->group)
                . pack('nn', $this->prune ? 0 : 1, $this->prune ? 1 : 0) . $source;
        }
        $message = pack('CCn', 0x20 | $this->type, 0, 0) . $body;

        return substr_replace($message, pack('n', Checksum::compute($message)), 2, 2);
    }

    public static function decode(string $data): self
    {
        if (strlen($data) < 4 || ord($data[0]) >> 4 !== 2) {
            throw new \UnexpectedValueException('PIM: поддерживается только версия 2');
        }
        $type = ord($data[0]) & 0x0F;
        if ($type === self::HELLO) {
            $holdtime = 105;
            for ($offset = 4; $offset + 4 <= strlen($data);) {
                ['option' => $option, 'length' => $length] = unpack('noption/nlength', $data, $offset);
                if ($option === 1 && $length === 2) {
                    $holdtime = unpack('n', $data, $offset + 4)[1];
                }
                $offset += 4 + $length;
            }

            return new self($type, holdtime: $holdtime);
        }
        if (strlen($data) < 34) {
            throw new \UnexpectedValueException('PIM: сообщение Join/Prune обрезано');
        }
        $joined = unpack('n', $data, 22)[1];

        return new self(
            $type,
            inet_ntop(substr($data, 6, 4)),
            inet_ntop(substr($data, 18, 4)),
            inet_ntop(substr($data, 30, 4)),
            $joined === 0,
            unpack('n', $data, 12)[1],
        );
    }

    public function describe(): string
    {
        $name = self::NAMES[$this->type] ?? "тип {$this->type}";
        if ($this->type === self::HELLO) {
            return "PIM Hello, holdtime {$this->holdtime} с";
        }
        $action = $this->type === self::JOIN_PRUNE ? ($this->prune ? 'отсечь' : 'присоединить') : '';

        return trim("PIM $name $action ({$this->source}, {$this->group}) → {$this->upstream}");
    }
}
