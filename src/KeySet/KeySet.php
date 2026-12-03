<?php

declare(strict_types=1);

namespace Warden\KeySet;

use Warden\KeyFormat;
use Warden\KeyHasher;
use Warden\KeyVerifier;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Several API keys for one consumer, each with a label, its own auto-disable
 * period and an on/off switch — so each person or machine that connects has
 * its own key, and one can be switched off without touching the others.
 *
 * <b>A separate class, not a change to SingleKey</b>, for the reason
 * KeyLifetime gives: a site loads one copy of Warden per request, possibly an
 * older one, so new behaviour lives in new classes a consumer can check for
 * with `class_exists(KeySet::class)`.
 *
 * Only hashes are stored ({@see KeyRecord}). A new key's plain text is
 * returned once by {@see issue()} and never again.
 *
 * <b>Verifying.</b> {@see verify()} returns the record a presented key
 * matches whether or not that key is on, so the consumer can tell its holder
 * the key is disabled or timed out — information only someone holding the key
 * receives. The consumer lets the request in only when
 * {@see KeyRecord::isActive()} is true, then calls {@see touch()}.
 *
 * The cost of verifying is one Argon2id check whatever is presented: the
 * candidate is picked by its display prefix (the key's first characters,
 * stored in clear), and {@see KeyVerifier} pads to one check when there is no
 * candidate. Checking every stored hash instead would make each request cost
 * as many checks as there are keys.
 */
final class KeySet
{
    /** Most keys one consumer may hold. */
    public const MAX_KEYS = 20;

    /** Longest label kept, in characters. */
    public const MAX_LABEL_LENGTH = 60;

    /** Longest auto-disable period accepted: ten years. */
    public const MAX_AUTO_DISABLE = 10 * 366 * 86400;

    /** How stale "last used" may get before a request writes it again. */
    public const TOUCH_INTERVAL = 300;

    private readonly KeyVerifier $verifier;

    /** @var \Closure(): int */
    private readonly \Closure $clock;

    /**
     * @param (\Closure(): int)|null $clock The time; tests pass their own.
     */
    public function __construct(
        private readonly KeySetStorage $storage,
        private readonly KeyFormat $format,
        private readonly KeyHasher $hasher = new KeyHasher(),
        ?KeyVerifier $verifier = null,
        ?\Closure $clock = null,
    ) {
        $this->verifier = $verifier ?? new KeyVerifier($this->hasher);
        $this->clock = $clock ?? static fn (): int => time();
    }

    public function now(): int
    {
        return ($this->clock)();
    }

    /** @return list<KeyRecord> */
    public function all(): array
    {
        $records = [];

        foreach ($this->storage->keyRecords() as $row) {
            $record = is_array($row) ? KeyRecord::fromArray($row) : null;

            if ($record !== null) {
                $records[] = $record;
            }
        }

        return $records;
    }

    public function get(string $id): ?KeyRecord
    {
        foreach ($this->all() as $record) {
            if ($record->id === $id) {
                return $record;
            }
        }

        return null;
    }

    public function isEmpty(): bool
    {
        return $this->all() === [];
    }

    public function isFull(): bool
    {
        return count($this->all()) >= self::MAX_KEYS;
    }

    /**
     * Mint a key, store its hash and return the key in plain text, the only
     * time it is available, with its record.
     *
     * @param int $autoDisableAfter Seconds until it switches itself off; 0 never.
     *
     * @return array{0: string, 1: KeyRecord}
     *
     * @throws \OverflowException       When the set already holds MAX_KEYS.
     * @throws \InvalidArgumentException For a negative or absurd period.
     */
    public function issue(string $label, int $autoDisableAfter): array
    {
        self::checkPeriod($autoDisableAfter);

        $records = $this->all();

        if (count($records) >= self::MAX_KEYS) {
            throw new \OverflowException(sprintf('A key set holds at most %d keys.', self::MAX_KEYS));
        }

        $key = $this->format->generate();
        $now = $this->now();

        $record = new KeyRecord(
            bin2hex(random_bytes(8)),
            self::cleanLabel($label),
            $this->hasher->hash($key),
            $this->format->displayPrefix($key),
            gmdate('Y-m-d H:i:s', $now),
            $autoDisableAfter,
            KeyRecord::countdownEnd($now, $autoDisableAfter),
        );

        $records[] = $record;
        $this->save($records);

        return [$key, $record];
    }

    /**
     * Add a key issued before this set existed — a consumer's old single key —
     * from its stored hash. Its countdown starts now, so moving to a KeySet
     * never switches off a key that was working.
     */
    public function import(string $hash, string $displayPrefix, string $createdAt, string $label, int $autoDisableAfter): ?KeyRecord
    {
        self::checkPeriod($autoDisableAfter);

        $records = $this->all();

        if ($hash === '' || count($records) >= self::MAX_KEYS) {
            return null;
        }

        foreach ($records as $record) {
            if (hash_equals($record->hash, $hash)) {
                return $record;
            }
        }

        $now = $this->now();
        $record = new KeyRecord(
            bin2hex(random_bytes(8)),
            self::cleanLabel($label),
            $hash,
            $displayPrefix,
            KeyRecord::timestamp($createdAt) === null ? gmdate('Y-m-d H:i:s', $now) : $createdAt,
            $autoDisableAfter,
            KeyRecord::countdownEnd($now, $autoDisableAfter),
        );

        $records[] = $record;
        $this->save($records);

        return $record;
    }

    /** Switch a key off. False when there is no such key. */
    public function disable(string $id): bool
    {
        return $this->change($id, static fn (KeyRecord $r): KeyRecord => $r->withDisabled(true));
    }

    /** Switch a key on and restart its full auto-disable period. */
    public function enable(string $id): bool
    {
        $now = $this->now();

        return $this->change($id, static fn (KeyRecord $r): KeyRecord => $r->enabledAt($now));
    }

    /** Give a key a new auto-disable period; see {@see KeyRecord::withAutoDisableAfter()}. */
    public function setAutoDisableAfter(string $id, int $seconds): bool
    {
        self::checkPeriod($seconds);
        $now = $this->now();

        return $this->change($id, static fn (KeyRecord $r): KeyRecord => $r->withAutoDisableAfter($seconds, $now));
    }

    public function relabel(string $id, string $label): bool
    {
        $label = self::cleanLabel($label);

        return $this->change($id, static fn (KeyRecord $r): KeyRecord => $r->withLabel($label));
    }

    /** Delete a key for good. */
    public function revoke(string $id): bool
    {
        $records = $this->all();
        $kept = array_values(array_filter($records, static fn (KeyRecord $r): bool => $r->id !== $id));

        if (count($kept) === count($records)) {
            return false;
        }

        $this->save($kept);

        return true;
    }

    /**
     * The record $presented is the key for, on or off; null when it is no
     * stored key. Costs one Argon2id check whatever is presented.
     */
    public function verify(string $presented): ?KeyRecord
    {
        $candidate = null;

        if ($this->format->looksLikeKey($presented)) {
            $prefix = $this->format->displayPrefix($presented);

            foreach ($this->all() as $record) {
                if (hash_equals($record->displayPrefix, $prefix)) {
                    $candidate = $record;
                    break;
                }
            }
        }

        $matched = $this->verifier->verify(
            $candidate === null ? '' : $presented,
            $candidate === null ? [] : [$candidate->hash],
            1
        );

        return $matched === null ? null : $candidate;
    }

    /**
     * Note that $record let a request in. Written at most every
     * TOUCH_INTERVAL seconds per key, so a busy client does not rewrite the
     * settings on every request.
     */
    public function touch(KeyRecord $record): void
    {
        $now = $this->now();
        $last = $record->lastUsedAt === '' ? null : KeyRecord::timestamp($record->lastUsedAt);

        if ($last !== null && $now - $last < self::TOUCH_INTERVAL) {
            return;
        }

        $at = gmdate('Y-m-d H:i:s', $now);
        $this->change($record->id, static fn (KeyRecord $r): KeyRecord => $r->withLastUsedAt($at));
    }

    /** @param \Closure(KeyRecord): KeyRecord $edit */
    private function change(string $id, \Closure $edit): bool
    {
        $records = $this->all();
        $found = false;

        foreach ($records as $i => $record) {
            if ($record->id === $id) {
                $records[$i] = $edit($record);
                $found = true;
            }
        }

        if ($found) {
            $this->save($records);
        }

        return $found;
    }

    /** @param list<KeyRecord> $records */
    private function save(array $records): void
    {
        $this->storage->storeKeyRecords(array_map(static fn (KeyRecord $r): array => $r->toArray(), $records));
    }

    private static function checkPeriod(int $seconds): void
    {
        if ($seconds < 0 || $seconds > self::MAX_AUTO_DISABLE) {
            throw new \InvalidArgumentException(sprintf(
                'An auto-disable period is 0 (never) to %d seconds; got %d.',
                self::MAX_AUTO_DISABLE,
                $seconds
            ));
        }
    }

    private static function cleanLabel(string $label): string
    {
        $label = trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $label));

        return mb_substr($label, 0, self::MAX_LABEL_LENGTH);
    }
}
