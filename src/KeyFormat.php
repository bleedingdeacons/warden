<?php

declare(strict_types=1);

namespace Warden;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * The shape of one consumer's API keys: a short literal prefix naming the
 * consumer ("int_", "prm_", "snt_"), then random bytes as lower-case hex.
 *
 * The prefix is there for people, not for security: a key pasted into the
 * wrong client, a log or a support message says whose it is. Everything after
 * it is the secret.
 *
 * <b>Display length.</b> An admin screen shows the first few characters so an
 * administrator can tell which key is live without anything that would let it
 * be reconstructed. Integrity also uses those characters as a lookup bucket in
 * its key table, which is why it keeps 8 while Promises and Sentinel show 12;
 * the length is the consumer's, not Warden's.
 */
final class KeyFormat
{
    public const DEFAULT_BYTES = 32;
    public const DEFAULT_DISPLAY_LENGTH = 12;

    /**
     * @param string       $prefix   Lower-case letters and an underscore, e.g. "snt_".
     * @param int<16, max> $bytes   Random bytes per key; 32 gives 256 bits.
     * @param int          $displayLength Characters of a key an admin screen
     *                                    may show, prefix included.
     */
    public function __construct(
        public readonly string $prefix,
        public readonly int $bytes = self::DEFAULT_BYTES,
        public readonly int $displayLength = self::DEFAULT_DISPLAY_LENGTH,
    ) {
        if (preg_match('/\A[a-z]{2,8}_\z/', $prefix) !== 1) {
            throw new \InvalidArgumentException(sprintf(
                'A key prefix is 2 to 8 lower-case letters and an underscore, e.g. "snt_"; got "%s".',
                $prefix
            ));
        }

        if ($bytes < 16) {
            throw new \InvalidArgumentException(sprintf('A key needs at least 16 random bytes; got %d.', $bytes));
        }

        if ($displayLength < strlen($prefix) || $displayLength > $this->length()) {
            throw new \InvalidArgumentException(sprintf(
                'The display length must cover the prefix and stay inside the key (%d to %d); got %d.',
                strlen($prefix),
                $this->length(),
                $displayLength
            ));
        }
    }

    /**
     * A fresh key. The caller shows it once and stores only its hash.
     */
    public function generate(): string
    {
        return $this->prefix . bin2hex(random_bytes($this->bytes));
    }

    /**
     * The length of every key this format issues.
     */
    public function length(): int
    {
        return strlen($this->prefix) + $this->bytes * 2;
    }

    /**
     * Whether a string could be a key this format issued.
     *
     * Costs a strlen and a regex, so a caller can refuse junk before it
     * spends any Argon2id time or a query on it. It leaks nothing: the format
     * is visible to every legitimate key holder. What matters — whether a
     * well-formed candidate is real — still costs the full verify.
     */
    public function looksLikeKey(string $candidate): bool
    {
        return strlen($candidate) === $this->length()
            && preg_match('/\A' . preg_quote($this->prefix, '/') . '[0-9a-f]{' . ($this->bytes * 2) . '}\z/', $candidate) === 1;
    }

    /**
     * The part of a key an admin screen may show.
     */
    public function displayPrefix(string $key): string
    {
        return substr($key, 0, $this->displayLength);
    }
}
