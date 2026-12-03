<?php

declare(strict_types=1);

namespace Warden\SingleKey;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * How long a {@see SingleKey} stays valid after it is issued: three months by
 * default, a different number of months, or never.
 *
 * <b>A separate class, not a change to SingleKey.</b> A site loads one copy of
 * Warden per request, and it may be a 1.0 copy shipped by another consumer.
 * A new parameter on SingleKey would then be silently dropped and every key
 * would live for ever; a new class is either found (in this consumer's own
 * vendor/, if the loaded copy lacks it) or visibly missing, so a consumer can
 * check `class_exists(KeyLifetime::class)` and know.
 *
 * The consumer checks it next to the key:
 *
 *     $valid = $key->verify($presented)
 *         && !$lifetime->hasExpired($key->createdAt());
 *
 * Verify first, always: that keeps the Argon2id cost the same whether or not
 * the key has expired, and it means only someone who holds the key learns
 * that it expired.
 *
 * The lifetime is applied to the key's stored creation time when checked, not
 * fixed when the key is issued. Changing the lifetime therefore moves the
 * expiry of the key already issued — which is what lets an administrator
 * extend a key, or switch expiry off, without handing out a new one.
 */
final class KeyLifetime
{
    public const DEFAULT_MONTHS = 3;

    /** Longest lifetime accepted, in months: ten years. */
    public const MAX_MONTHS = 120;

    /** @var \Closure(): int */
    private \Closure $clock;

    /**
     * @param int                    $months How many months a key lives;
     *                                       0 means it never expires.
     * @param (\Closure(): int)|null $clock  The time; tests pass their own.
     */
    public function __construct(
        public readonly int $months = self::DEFAULT_MONTHS,
        ?\Closure $clock = null,
    ) {
        if ($months < 0 || $months > self::MAX_MONTHS) {
            throw new \InvalidArgumentException(sprintf(
                'A key lifetime is 0 (never expires) to %d months; got %d.',
                self::MAX_MONTHS,
                $months
            ));
        }

        $this->clock = $clock ?? static fn (): int => time();
    }

    /** A lifetime that never ends. */
    public static function never(): self
    {
        return new self(0);
    }

    public function expires(): bool
    {
        return $this->months > 0;
    }

    /**
     * When a key issued at $createdAt expires, "Y-m-d H:i:s" UTC; '' when
     * keys never expire or no key is issued.
     *
     * Calendar months, as PHP counts them: a key issued on 31 January with a
     * lifetime of one month expires on 3 March (or 2 March in a leap year),
     * never before a full month has passed.
     *
     * @param string $createdAt "Y-m-d H:i:s" UTC, as SingleKey::createdAt()
     *                          gives it; '' when no key is issued.
     */
    public function expiresAt(string $createdAt): string
    {
        $expiry = $this->expiry($createdAt);

        return $expiry === null ? '' : $expiry->format('Y-m-d H:i:s');
    }

    /**
     * Whether a key issued at $createdAt has expired.
     *
     * False when keys never expire. True when they do and the creation time
     * cannot be read: a key whose age is unknown is treated as too old.
     * False when no key is issued ($createdAt ''), because there is nothing to
     * expire — SingleKey already refuses every key then.
     */
    public function hasExpired(string $createdAt): bool
    {
        if (!$this->expires() || $createdAt === '') {
            return false;
        }

        $expiry = $this->expiry($createdAt);

        return $expiry === null || ($this->clock)() >= $expiry->getTimestamp();
    }

    private function expiry(string $createdAt): ?\DateTimeImmutable
    {
        if (!$this->expires() || $createdAt === '') {
            return null;
        }

        $created = \DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $createdAt, new \DateTimeZone('UTC'));

        if ($created === false) {
            return null;
        }

        return $created->modify(sprintf('+%d months', $this->months));
    }
}
