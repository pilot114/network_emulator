<?php

declare(strict_types=1);

namespace Oleg\NetworkEmulator\Tls;

/**
 * Криптография и сообщения TLS 1.3 (RFC 8446) для одного набора: TLS_AES_128_GCM_SHA256,
 * обмен ключами X25519, подпись Ed25519. Общая часть для TLS поверх TCP и для QUIC.
 */
final class Tls13
{
    public const CIPHER_SUITE = 0x1301;
    public const GROUP_X25519 = 0x001d;
    public const ED25519 = 0x0807;
    public const CLIENT_HELLO = 1;
    public const SERVER_HELLO = 2;
    public const ENCRYPTED_EXTENSIONS = 8;
    public const CERTIFICATE = 11;
    public const CERTIFICATE_VERIFY = 15;
    public const FINISHED = 20;
    private const EXT_SERVER_NAME = 0;
    private const EXT_SUPPORTED_GROUPS = 10;
    private const EXT_SIGNATURE_ALGORITHMS = 13;
    private const EXT_ALPN = 16;
    private const EXT_SUPPORTED_VERSIONS = 43;
    private const EXT_KEY_SHARE = 51;
    public const EXT_QUIC_PARAMETERS = 57;
    /** Самоподписанный сертификат Ed25519 «network-emulator» (ключ — SHA-256 строки, см. privateKey()). */
    private const CERTIFICATE_DER = 'MIIBkTCCAUOgAwIBAgIBATAFBgMrZXAwWDEZMBcGA1UEAwwQbmV0d29yay1lbXVsYXRvcjEZMBcGA1UECgwQbmV0d29yay1lbXVsYXRvcjELMAkGA1UEBhMCQVUxEzARBgNVBAgMClNvbWUtU3RhdGUwHhcNMjYxMTI5MjAyNDI3WhcNMzYxMTI2MjAyNDI3WjBYMRkwFwYDVQQDDBBuZXR3b3JrLWVtdWxhdG9yMRkwFwYDVQQKDBBuZXR3b3JrLWVtdWxhdG9yMQswCQYDVQQGEwJBVTETMBEGA1UECAwKU29tZS1TdGF0ZTAqMAUGAytlcAMhALkuWkJkT3JtVgeJDgyryrmigUOa54jTCs7lK89Y97gcozIwMDAdBgNVHQ4EFgQULayZA7dPNmPS0u0yPD1oI4tHeEEwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQAscX2RAnQ0jWbPWHJ7uMgbIGdwm8YIi1GCuu4puZ165dWK03wj78bz/EybByQiNM+Op6NrSfOmxQfWmTo1alEG';

    // --- HKDF и расписание ключей (RFC 5869, RFC 8446 §7.1) ---------------------------------

    public static function extract(string $salt, string $ikm): string
    {
        return hash_hmac('sha256', $ikm, $salt === '' ? str_repeat("\0", 32) : $salt, true);
    }

    public static function expand(string $prk, string $info, int $length): string
    {
        $output = '';
        $block = '';
        for ($i = 1; strlen($output) < $length; $i++) {
            $block = hash_hmac('sha256', $block . $info . chr($i), $prk, true);
            $output .= $block;
        }

        return substr($output, 0, $length);
    }

    /** HKDF-Expand-Label: метка с префиксом «tls13 ». */
    public static function expandLabel(string $secret, string $label, string $context, int $length): string
    {
        $label = "tls13 $label";

        return self::expand($secret, pack('n', $length) . chr(strlen($label)) . $label . chr(strlen($context)) . $context, $length);
    }

    public static function deriveSecret(string $secret, string $label, string $transcript): string
    {
        return self::expandLabel($secret, $label, hash('sha256', $transcript, true), 32);
    }

    /** @return array{key: string, iv: string} ключ AES-128-GCM и IV записи */
    public static function trafficKeys(string $secret, string $prefix = ''): array
    {
        return ['key' => self::expandLabel($secret, "{$prefix}key", '', 16), 'iv' => self::expandLabel($secret, "{$prefix}iv", '', 12)];
    }

    /** AES-128-GCM: шифротекст с тегом; nonce = IV XOR номер. */
    public static function seal(string $key, string $iv, int $sequence, string $aad, string $plaintext): string
    {
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-128-gcm', $key, OPENSSL_RAW_DATA, self::nonce($iv, $sequence), $tag, $aad, 16);

        return $ciphertext . $tag;
    }

    public static function open(string $key, string $iv, int $sequence, string $aad, string $ciphertext): ?string
    {
        if (strlen($ciphertext) < 16) {
            return null;
        }
        $plaintext = openssl_decrypt(substr($ciphertext, 0, -16), 'aes-128-gcm', $key, OPENSSL_RAW_DATA, self::nonce($iv, $sequence), substr($ciphertext, -16), $aad);

        return $plaintext === false ? null : $plaintext;
    }

    private static function nonce(string $iv, int $sequence): string
    {
        return $iv ^ str_pad(pack('J', $sequence), 12, "\0", STR_PAD_LEFT);
    }

    // --- ключи и сертификат ------------------------------------------------------------

    /** @return array{private: \OpenSSLAsymmetricKey, public: string} пара X25519 из 32 случайных байт */
    public static function keyPair(string $random): array
    {
        $key = openssl_pkey_new(['x25519' => ['priv_key' => $random]]);

        return ['private' => $key, 'public' => openssl_pkey_get_details($key)['x25519']['pub_key']];
    }

    public static function sharedSecret(\OpenSSLAsymmetricKey $private, string $peerPublic): string
    {
        return openssl_pkey_derive(openssl_pkey_new(['x25519' => ['pub_key' => $peerPublic]]), $private);
    }

    public static function certificate(): string
    {
        return base64_decode(self::CERTIFICATE_DER);
    }

    public static function sign(string $data): string
    {
        $key = openssl_pkey_new(['ed25519' => ['priv_key' => hash('sha256', 'network-emulator certificate', true)]]);
        openssl_sign($data, $signature, $key, 0);

        return $signature;
    }

    // --- сообщения рукопожатия --------------------------------------------------------------

    public static function message(int $type, string $body): string
    {
        return chr($type) . substr(pack('N', strlen($body)), 1) . $body;
    }

    /** @param list<string> $alpn */
    public static function clientHello(string $random, string $sessionId, string $serverName, string $keyShare, array $alpn, ?string $quicParameters): string
    {
        $extensions = self::extension(self::EXT_SERVER_NAME, self::vector(chr(0) . self::vector($serverName, 2), 2))
            . self::extension(self::EXT_SUPPORTED_GROUPS, self::vector(pack('n', self::GROUP_X25519), 2))
            . self::extension(self::EXT_SIGNATURE_ALGORITHMS, self::vector(pack('nnn', self::ED25519, 0x0403, 0x0804), 2))
            . self::extension(self::EXT_SUPPORTED_VERSIONS, self::vector(pack('n', 0x0304), 1))
            . self::extension(self::EXT_KEY_SHARE, self::vector(pack('n', self::GROUP_X25519) . self::vector($keyShare, 2), 2))
            . self::extension(self::EXT_ALPN, self::vector(implode('', array_map(static fn(string $p) => self::vector($p, 1), $alpn)), 2));
        if ($quicParameters !== null) {
            $extensions .= self::extension(self::EXT_QUIC_PARAMETERS, $quicParameters);
        }
        $body = pack('n', 0x0303) . $random . self::vector($sessionId, 1) . self::vector(pack('n', self::CIPHER_SUITE), 2) . "\x01\x00" . self::vector($extensions, 2);

        return self::message(self::CLIENT_HELLO, $body);
    }

    public static function serverHello(string $random, string $sessionId, string $keyShare): string
    {
        $extensions = self::extension(self::EXT_SUPPORTED_VERSIONS, pack('n', 0x0304))
            . self::extension(self::EXT_KEY_SHARE, pack('n', self::GROUP_X25519) . self::vector($keyShare, 2));

        return self::message(self::SERVER_HELLO, pack('n', 0x0303) . $random . self::vector($sessionId, 1) . pack('nC', self::CIPHER_SUITE, 0) . self::vector($extensions, 2));
    }

    public static function encryptedExtensions(?string $alpn, ?string $quicParameters): string
    {
        $extensions = $alpn === null ? '' : self::extension(self::EXT_ALPN, self::vector(self::vector($alpn, 1), 2));
        if ($quicParameters !== null) {
            $extensions .= self::extension(self::EXT_QUIC_PARAMETERS, $quicParameters);
        }

        return self::message(self::ENCRYPTED_EXTENSIONS, self::vector($extensions, 2));
    }

    public static function certificateMessage(): string
    {
        return self::message(self::CERTIFICATE, "\0" . self::vector(self::vector(self::certificate(), 3) . "\0\0", 3));
    }

    public static function certificateVerify(string $transcript): string
    {
        $content = str_repeat("\x20", 64) . "TLS 1.3, server CertificateVerify\0" . hash('sha256', $transcript, true);

        return self::message(self::CERTIFICATE_VERIFY, pack('n', self::ED25519) . self::vector(self::sign($content), 2));
    }

    public static function finished(string $baseKey, string $transcript): string
    {
        $finishedKey = self::expandLabel($baseKey, 'finished', '', 32);

        return self::message(self::FINISHED, hash_hmac('sha256', hash('sha256', $transcript, true), $finishedKey, true));
    }

    /**
     * Поля ClientHello или ServerHello, нужные для согласования.
     *
     * @return array{random: string, sessionId: string, serverName: ?string, keyShare: ?string, alpn: list<string>, quic: ?string}
     */
    public static function parseHello(string $message): array
    {
        $body = substr($message, 4);
        $offset = 2;
        $random = substr($body, $offset, 32);
        $offset += 32;
        $sessionId = substr($body, $offset + 1, ord($body[$offset]));
        $offset += 1 + strlen($sessionId);
        if (ord($message[0]) === self::CLIENT_HELLO) {
            $offset += 2 + unpack('n', $body, $offset)[1]; // наборы шифров
            $offset += 1 + ord($body[$offset]);             // сжатие
        } else {
            $offset += 3; // набор шифров и сжатие
        }
        $result = ['random' => $random, 'sessionId' => $sessionId, 'serverName' => null, 'keyShare' => null, 'alpn' => [], 'quic' => null];
        $end = $offset + 2 + unpack('n', $body, $offset)[1];
        for ($offset += 2; $offset + 4 <= $end;) {
            ['type' => $type, 'length' => $length] = unpack('ntype/nlength', $body, $offset);
            $value = substr($body, $offset + 4, $length);
            $offset += 4 + $length;
            match ($type) {
                self::EXT_SERVER_NAME => $result['serverName'] = substr($value, 5),
                self::EXT_KEY_SHARE => $result['keyShare'] = ord($message[0]) === self::CLIENT_HELLO ? substr($value, 6, 32) : substr($value, 4, 32),
                self::EXT_ALPN => $result['alpn'] = self::alpnList(substr($value, 2)),
                self::EXT_QUIC_PARAMETERS => $result['quic'] = $value,
                default => null,
            };
        }

        return $result;
    }

    /** ALPN из EncryptedExtensions. */
    public static function parseAlpn(string $message): ?string
    {
        $body = substr($message, 6);
        for ($offset = 0; $offset + 4 <= strlen($body);) {
            ['type' => $type, 'length' => $length] = unpack('ntype/nlength', $body, $offset);
            if ($type === self::EXT_ALPN) {
                return self::alpnList(substr($body, $offset + 6, $length - 2))[0] ?? null;
            }
            $offset += 4 + $length;
        }

        return null;
    }

    /** @return list<string> */
    private static function alpnList(string $data): array
    {
        $list = [];
        for ($offset = 0; $offset < strlen($data);) {
            $length = ord($data[$offset]);
            $list[] = substr($data, $offset + 1, $length);
            $offset += 1 + $length;
        }

        return $list;
    }

    private static function extension(int $type, string $value): string
    {
        return pack('nn', $type, strlen($value)) . $value;
    }

    private static function vector(string $data, int $lengthBytes): string
    {
        return substr(pack('N', strlen($data)), 4 - $lengthBytes) . $data;
    }
}
