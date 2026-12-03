<?php

declare(strict_types=1);

namespace Warden\KeySet;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * One key in a {@see KeySet}: what is stored about it, never the key itself.
 *
 * <b>Auto-disable, not a lifetime.</b> Each key has its own period after
 * which it switches itself off ({@see $autoDisableAfter}, in seconds; 0 means
 * never). The countdown runs from the moment the key was issued or last
 * enabled, and {@see $disablesAt} records when it ends. A key that has run
 * out stays off until an administrator presses Enable, which starts the full
 * period again. Changing the period of a key that is on restarts its
 * countdown; changing it on a key that is off only takes effect at the next
 * Enable — so a key that switched itself off never comes back by itself.
 *
 * Times are "Y-m-d H:i:s" UTC strings, as the rest of Warden stores them.
 */
final class KeyRecord
{
    public const STATUS_ACTIVE = 'active';

    /** Switched off by an administrator. */
    public const STATUS_DISABLED = 'disabled';

    /** Switched itself off when its auto-disable period ran out. */
    public const STATUS_TIMED_OUT = 'timed_out';

    /**
     * @param string $id               Random, stable: what the admin buttons name.
     * @param string $label            Who or what the key is for, e.g. "Dave's laptop".
     * @param string $hash             Argon2id hash of the key.
     * @param string $displayPrefix    The key's first characters, safe to show.
     * @param string $createdAt        When it was issued.
     * @param int    $autoDisableAfter Seconds from enabling to switching off; 0 never.
     * @param string $disablesAt       When the running countdown ends; '' when it never does.
     * @param bool   $disabled         Switched off by an administrator.
     * @param string $lastUsedAt       When it last let a request in; '' if never.
     */
    public function __construct(
        public readonly string $id,
        public readonly string $label,
        public readonly string $hash,
        public readonly string $displayPrefix,
        public readonly string $createdAt,
        public readonly int $autoDisableAfter,
        public readonly string $disablesAt,
        public readonly bool $disabled = false,
        public readonly string $lastUsedAt = '',
    ) {
    }

    /**
     * The record as stored, for a {@see KeySetStorage}.
     *
     * @return array{id: string, label: string, hash: string, display_prefix: string, created_at: string, auto_disable_after: int, disables_at: string, disabled: bool, last_used_at: string}
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'label' => $this->label,
            'hash' => $this->hash,
            'display_prefix' => $this->displayPrefix,
            'created_at' => $this->createdAt,
            'auto_disable_after' => $this->autoDisableAfter,
            'disables_at' => $this->disablesAt,
            'disabled' => $this->disabled,
            'last_used_at' => $this->lastUsedAt,
        ];
    }

    /**
     * A record read back from storage; null when it is not one (no id or no
     * hash), so a damaged row is dropped rather than trusted.
     *
     * @param array<mixed> $row
     */
    public static function fromArray(array $row): ?self
    {
        $string = static fn (string $field): string => is_scalar($row[$field] ?? null) ? (string) $row[$field] : '';

        $id = $string('id');
        $hash = $string('hash');

        if ($id === '' || $hash === '') {
            return null;
        }

        $after = $row['auto_disable_after'] ?? 0;

        return new self(
            $id,
            $string('label'),
            $hash,
            $string('display_prefix'),
            $string('created_at'),
            is_numeric($after) ? max(0, (int) $after) : 0,
            $string('disables_at'),
            (bool) ($row['disabled'] ?? false),
            $string('last_used_at'),
        );
    }

    /**
     * Whether the key lets requests in at $now: one of the STATUS_ constants.
     *
     * A countdown end that cannot be read counts as passed: a key whose state
     * is unknown is treated as off.
     */
    public function status(int $now): string
    {
        if ($this->disabled) {
            return self::STATUS_DISABLED;
        }

        if ($this->disablesAt === '') {
            return self::STATUS_ACTIVE;
        }

        $end = self::timestamp($this->disablesAt);

        return $end === null || $now >= $end ? self::STATUS_TIMED_OUT : self::STATUS_ACTIVE;
    }

    public function isActive(int $now): bool
    {
        return $this->status($now) === self::STATUS_ACTIVE;
    }

    /**
     * Seconds until the key switches itself off; null when it never will
     * (no period) or is already off.
     */
    public function secondsLeft(int $now): ?int
    {
        if (!$this->isActive($now) || $this->disablesAt === '') {
            return null;
        }

        return (int) self::timestamp($this->disablesAt) - $now;
    }

    public function withDisabled(bool $disabled): self
    {
        return $this->with(disabled: $disabled);
    }

    /** The countdown restarted from $now with the record's own period. */
    public function enabledAt(int $now): self
    {
        return $this->with(disabled: false, disablesAt: self::countdownEnd($now, $this->autoDisableAfter));
    }

    /**
     * A new period. On a key that is on at $now the countdown restarts with
     * it; on a key that is off it waits for the next Enable.
     */
    public function withAutoDisableAfter(int $seconds, int $now): self
    {
        $record = $this->with(autoDisableAfter: $seconds);

        return $this->isActive($now) ? $record->enabledAt($now) : $record;
    }

    public function withLastUsedAt(string $at): self
    {
        return $this->with(lastUsedAt: $at);
    }

    public function withLabel(string $label): self
    {
        return $this->with(label: $label);
    }

    /** When a countdown of $seconds started at $now ends; '' for none. */
    public static function countdownEnd(int $now, int $seconds): string
    {
        return $seconds > 0 ? gmdate('Y-m-d H:i:s', $now + $seconds) : '';
    }

    /** A stored "Y-m-d H:i:s" UTC time as a timestamp; null if unreadable. */
    public static function timestamp(string $utc): ?int
    {
        $time = \DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $utc, new \DateTimeZone('UTC'));

        return $time === false ? null : $time->getTimestamp();
    }

    private function with(
        ?string $label = null,
        ?int $autoDisableAfter = null,
        ?string $disablesAt = null,
        ?bool $disabled = null,
        ?string $lastUsedAt = null,
    ): self {
        return new self(
            $this->id,
            $label ?? $this->label,
            $this->hash,
            $this->displayPrefix,
            $this->createdAt,
            $autoDisableAfter ?? $this->autoDisableAfter,
            $disablesAt ?? $this->disablesAt,
            $disabled ?? $this->disabled,
            $lastUsedAt ?? $this->lastUsedAt,
        );
    }
}
