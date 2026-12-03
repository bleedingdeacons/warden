<?php

declare(strict_types=1);

use Warden\SingleKey\KeyLifetime;

function lifetimeAt(string $nowUtc, int $months = KeyLifetime::DEFAULT_MONTHS): KeyLifetime
{
    $now = (new DateTimeImmutable($nowUtc, new DateTimeZone('UTC')))->getTimestamp();

    return new KeyLifetime($months, static fn (): int => $now);
}

describe('KeyLifetime', function () {
    it('defaults to three months', function () {
        $lifetime = new KeyLifetime();

        expect($lifetime->months)->toBe(3)
            ->and($lifetime->expires())->toBeTrue()
            ->and($lifetime->expiresAt('2026-12-03 19:45:29'))->toBe('2027-03-03 19:45:29');
    });

    it('keeps a key valid until the moment it expires', function () {
        expect(lifetimeAt('2027-03-03 19:45:28')->hasExpired('2026-12-03 19:45:29'))->toBeFalse()
            ->and(lifetimeAt('2027-03-03 19:45:29')->hasExpired('2026-12-03 19:45:29'))->toBeTrue()
            ->and(lifetimeAt('2028-01-01 00:00:00')->hasExpired('2026-12-03 19:45:29'))->toBeTrue();
    });

    it('takes another number of months', function () {
        expect(lifetimeAt('2027-05-01 00:00:00', 6)->hasExpired('2026-12-03 19:45:29'))->toBeFalse()
            ->and((new KeyLifetime(12))->expiresAt('2026-12-03 19:45:29'))->toBe('2027-12-03 19:45:29');
    });

    it('never expires a key when the lifetime is zero', function () {
        $never = KeyLifetime::never();

        expect($never->expires())->toBeFalse()
            ->and($never->expiresAt('2020-01-01 00:00:00'))->toBe('')
            ->and($never->hasExpired('2020-01-01 00:00:00'))->toBeFalse();
    });

    // The lifetime is applied when checked, so changing it moves the expiry
    // of a key already issued — the override an administrator relies on.
    it('extends an expired key when the lifetime is lengthened', function () {
        expect(lifetimeAt('2027-04-01 00:00:00', 3)->hasExpired('2026-12-03 19:45:29'))->toBeTrue()
            ->and(lifetimeAt('2027-04-01 00:00:00', 6)->hasExpired('2026-12-03 19:45:29'))->toBeFalse();
    });

    it('has nothing to expire when no key is issued', function () {
        expect(lifetimeAt('2030-01-01 00:00:00')->hasExpired(''))->toBeFalse()
            ->and((new KeyLifetime())->expiresAt(''))->toBe('');
    });

    it('treats a key of unknown age as expired', function () {
        expect(lifetimeAt('2026-12-03 00:00:00')->hasExpired('not a date'))->toBeTrue()
            ->and((new KeyLifetime())->expiresAt('not a date'))->toBe('');
    });

    it('counts calendar months as PHP does', function () {
        expect((new KeyLifetime(1))->expiresAt('2027-01-31 12:00:00'))->toBe('2027-03-03 12:00:00');
    });

    it('refuses a negative or absurd lifetime', function (int $months) {
        new KeyLifetime($months);
    })->with([-1, KeyLifetime::MAX_MONTHS + 1])->throws(InvalidArgumentException::class);
});
