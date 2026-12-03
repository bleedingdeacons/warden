<?php

declare(strict_types=1);

use BleedingDeacons\WpMocks\Exceptions\WpDieException;
use BleedingDeacons\WpMocks\WpState;
use Warden\KeyFormat;
use Warden\KeySet\KeyRecord;
use Warden\KeySet\KeySet;
use Warden\KeySet\KeySetAdminSection;
use Warden\Tests\Support\InMemoryKeySetStorage;

use function Brain\Monkey\Functions\when;

const KEYSET_START = 1_796_300_000; // 2026-12-03 ~ 10:13 UTC

beforeEach(function () {
    $this->now = KEYSET_START;
    $this->storage = new InMemoryKeySetStorage();
    $this->keys = new KeySet($this->storage, new KeyFormat('snt_'), clock: fn (): int => $this->now);
});

afterEach(function () {
    $_POST = [];
});

describe('KeySet', function () {
    it('issues labelled keys, keeping only their hashes', function () {
        [$key, $record] = $this->keys->issue("  Dave's laptop\n", 7 * 86400);

        expect($key)->toMatch('/\Asnt_[0-9a-f]{64}\z/')
            ->and($record->label)->toBe("Dave's laptop")
            ->and($record->hash)->toStartWith('$argon2id$')
            ->and($record->displayPrefix)->toBe(substr($key, 0, 12))
            ->and($record->id)->toMatch('/\A[0-9a-f]{16}\z/')
            ->and($record->createdAt)->toBe(gmdate('Y-m-d H:i:s', KEYSET_START))
            ->and($record->disablesAt)->toBe(gmdate('Y-m-d H:i:s', KEYSET_START + 7 * 86400))
            ->and(json_encode($this->storage->records))->not->toContain(substr($key, 12));
    });

    it('verifies each key to its own record, and nothing else', function () {
        [$first, $a] = $this->keys->issue('one', 0);
        [$second, $b] = $this->keys->issue('two', 0);

        expect($this->keys->verify($first)?->id)->toBe($a->id)
            ->and($this->keys->verify($second)?->id)->toBe($b->id)
            ->and($this->keys->verify('snt_' . str_repeat('0', 64)))->toBeNull()
            ->and($this->keys->verify(substr($first, 0, 12) . str_repeat('0', 56)))->toBeNull()
            ->and($this->keys->verify('not-a-key'))->toBeNull()
            ->and($this->keys->verify(''))->toBeNull();
    });

    it('disables one key without touching the others', function () {
        [$first, $a] = $this->keys->issue('one', 0);
        [$second] = $this->keys->issue('two', 0);

        $this->keys->disable($a->id);

        expect($this->keys->verify($first)?->status($this->now))->toBe(KeyRecord::STATUS_DISABLED)
            ->and($this->keys->verify($second)?->isActive($this->now))->toBeTrue();
    });

    it('disables a key itself when its period runs out', function () {
        [$key] = $this->keys->issue('short', 3600);

        expect($this->keys->verify($key)?->secondsLeft($this->now))->toBe(3600);

        $this->now += 3599;
        expect($this->keys->verify($key)?->isActive($this->now))->toBeTrue()
            ->and($this->keys->verify($key)?->secondsLeft($this->now))->toBe(1);

        $this->now += 1;
        expect($this->keys->verify($key)?->status($this->now))->toBe(KeyRecord::STATUS_TIMED_OUT)
            ->and($this->keys->verify($key)?->secondsLeft($this->now))->toBeNull();
    });

    it('restarts the full period when the key is enabled again', function () {
        [$key, $record] = $this->keys->issue('short', 3600);

        $this->now += 5000;
        $this->keys->enable($record->id);
        $this->now += 3599;

        expect($this->keys->verify($key)?->isActive($this->now))->toBeTrue()
            ->and($this->keys->verify($key)?->secondsLeft($this->now))->toBe(1);
    });

    it('restarts the period of a manually disabled key on Enable, too', function () {
        [$key, $record] = $this->keys->issue('k', 86400);

        $this->now += 80000;
        $this->keys->disable($record->id);
        $this->now += 100;
        $this->keys->enable($record->id);

        expect($this->keys->verify($key)?->secondsLeft($this->now))->toBe(86400);
    });

    it('never disables a key whose period is never', function () {
        [$key] = $this->keys->issue('forever', 0);

        $this->now += 20 * 365 * 86400;

        expect($this->keys->verify($key)?->isActive($this->now))->toBeTrue()
            ->and($this->keys->verify($key)?->secondsLeft($this->now))->toBeNull();
    });

    it('restarts the countdown when an enabled key gets a new period', function () {
        [$key, $record] = $this->keys->issue('k', 3600);

        $this->now += 3000;
        $this->keys->setAutoDisableAfter($record->id, 86400);

        expect($this->keys->verify($key)?->secondsLeft($this->now))->toBe(86400);
    });

    // A key that switched itself off stays off until someone presses Enable.
    it('does not wake a timed-out key by lengthening its period', function () {
        [$key, $record] = $this->keys->issue('k', 3600);

        $this->now += 4000;
        $this->keys->setAutoDisableAfter($record->id, 86400);

        expect($this->keys->verify($key)?->status($this->now))->toBe(KeyRecord::STATUS_TIMED_OUT);

        $this->keys->enable($record->id);

        expect($this->keys->verify($key)?->secondsLeft($this->now))->toBe(86400);
    });

    it('deletes a revoked key', function () {
        [$key, $record] = $this->keys->issue('k', 0);

        expect($this->keys->revoke($record->id))->toBeTrue()
            ->and($this->keys->verify($key))->toBeNull()
            ->and($this->keys->isEmpty())->toBeTrue()
            ->and($this->keys->revoke($record->id))->toBeFalse();
    });

    it('writes "last used" at most every few minutes', function () {
        [$key] = $this->keys->issue('k', 0);
        $writes = $this->storage->writes;

        $this->keys->touch($this->keys->verify($key));
        $this->now += KeySet::TOUCH_INTERVAL - 1;
        $this->keys->touch($this->keys->verify($key));

        expect($this->storage->writes)->toBe($writes + 1)
            ->and($this->keys->verify($key)?->lastUsedAt)->toBe(gmdate('Y-m-d H:i:s', KEYSET_START));

        $this->now += 1;
        $this->keys->touch($this->keys->verify($key));

        expect($this->storage->writes)->toBe($writes + 2);
    });

    it('imports an old single key, starting its countdown now', function () {
        $legacy = 'snt_' . str_repeat('ab', 32);
        $hash = password_hash($legacy, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 1]);

        $record = $this->keys->import($hash, substr($legacy, 0, 12), '2026-08-15 10:00:00', 'Original key', 90 * 86400);
        $again = $this->keys->import($hash, substr($legacy, 0, 12), '2026-08-15 10:00:00', 'Original key', 90 * 86400);

        expect($record?->createdAt)->toBe('2026-08-15 10:00:00')
            ->and($this->keys->verify($legacy)?->secondsLeft($this->now))->toBe(90 * 86400)
            ->and($again?->id)->toBe($record?->id)
            ->and($this->keys->all())->toHaveCount(1);
    });

    it('holds at most MAX_KEYS', function () {
        $this->storage->records = array_map(
            fn (int $i): array => (new KeyRecord(sprintf('%016x', $i), "k$i", 'x', 'snt_0000', '2026-12-01 00:00:00', 0, ''))->toArray(),
            range(1, KeySet::MAX_KEYS)
        );

        expect($this->keys->isFull())->toBeTrue();

        $this->keys->issue('one too many', 0);
    })->throws(OverflowException::class);

    it('refuses a negative or absurd period', function (int $seconds) {
        $this->keys->issue('k', $seconds);
    })->with([-1, KeySet::MAX_AUTO_DISABLE + 1])->throws(InvalidArgumentException::class);

    it('drops a stored row that is not a key', function () {
        $this->storage->records = [['id' => 'abc'], ['hash' => 'x'], 'junk'];

        expect($this->keys->all())->toBe([]);
    });

    it('treats a countdown end it cannot read as passed', function () {
        $record = new KeyRecord('0123456789abcdef', 'k', 'h', 'p', '2026-12-01 00:00:00', 3600, 'garbage');

        expect($record->status(KEYSET_START))->toBe(KeyRecord::STATUS_TIMED_OUT);
    });
});

describe('KeySetAdminSection', function () {
    beforeEach(function () {
        when('submit_button')->alias(function (string $text = ''): void {
            echo '<button>' . $text . '</button>';
        });

        $this->section = new KeySetAdminSection($this->keys, 'sentinel_mcp', 'https://example.test/wp-admin/admin.php?page=sentinel-mcp');
    });

    it('names and hooks its five actions', function () {
        $this->section->register();

        foreach (['add', 'enable', 'disable', 'revoke', 'auto_disable'] as $verb) {
            expect(has_action('admin_post_sentinel_mcp_' . $verb . '_key'))->not->toBeFalse();
        }
    });

    it('offers to add a key when there are none', function () {
        $html = captureOutput(fn () => $this->section->render());

        expect($html)->toContain('No keys have been added')
            ->toContain('Add API key')
            ->toContain('value="' . KeySetAdminSection::DEFAULT_AUTO_DISABLE . '" selected');
    });

    it('adds a labelled key, shows it once, then lists it with its time left', function () {
        $_POST = ['label' => 'Build server', 'auto_disable_after' => (string) (7 * 86400)];
        $this->section->handleAdd();
        $this->now += 3600 + 120;

        $first = captureOutput(fn () => $this->section->render());
        $second = captureOutput(fn () => $this->section->render());

        preg_match('/snt_[0-9a-f]{64}/', $first, $m);

        expect($m)->toHaveCount(1)
            ->and($this->keys->verify($m[0])?->label)->toBe('Build server')
            ->and($second)->not->toContain($m[0])
            ->and($second)->toContain('Build server')
            ->and($second)->toContain(substr($m[0], 0, 12))
            ->and($second)->toContain('6 days 22 hours left')
            ->and($second)->toContain('>Disable<')
            ->and(end(WpState::$redirects))->toBe('https://example.test/wp-admin/admin.php?page=sentinel-mcp');
    });

    it('falls back to the default period for one it does not offer', function () {
        $_POST = ['label' => 'k', 'auto_disable_after' => '12345'];
        $this->section->handleAdd();

        expect($this->keys->all()[0]->autoDisableAfter)->toBe(KeySetAdminSection::DEFAULT_AUTO_DISABLE);
    });

    it('disables, enables, re-times and revokes the key it is told to', function () {
        [, $a] = $this->keys->issue('a', 3600);
        [, $b] = $this->keys->issue('b', 3600);

        $_POST = ['key_id' => $a->id];
        $this->section->handleDisable();
        expect($this->keys->get($a->id)?->disabled)->toBeTrue()
            ->and($this->keys->get($b->id)?->disabled)->toBeFalse();

        $this->now += 600;
        $this->section->handleEnable();
        expect($this->keys->get($a->id)?->secondsLeft($this->now))->toBe(3600);

        $_POST = ['key_id' => $a->id, 'auto_disable_after' => '0'];
        $this->section->handleAutoDisable();
        expect($this->keys->get($a->id)?->secondsLeft($this->now))->toBeNull()
            ->and($this->keys->get($a->id)?->isActive($this->now + 10 * 365 * 86400))->toBeTrue();

        $_POST = ['key_id' => $a->id];
        $this->section->handleRevoke();
        expect($this->keys->get($a->id))->toBeNull()
            ->and($this->keys->get($b->id))->not->toBeNull();
    });

    it('shows a timed-out key as disabled automatically, with Enable', function () {
        $this->keys->issue('short', 3600);
        $this->now += 7200;

        $html = captureOutput(fn () => $this->section->render());

        expect($html)->toContain('Disabled automatically')
            ->toContain('Enable restarts the timer')
            ->toContain('>Enable<');
    });

    it('ignores a key id that is not one', function () {
        [, $a] = $this->keys->issue('a', 0);

        $_POST = ['key_id' => $a->id . "' OR 1"];
        $this->section->handleRevoke();

        expect($this->keys->get($a->id))->not->toBeNull();
    });

    it('refuses every handler without the capability', function (string $handler) {
        WpState::$userCan = false;

        $this->section->{$handler}();
    })->with(['handleAdd', 'handleEnable', 'handleDisable', 'handleRevoke', 'handleAutoDisable'])
        ->throws(WpDieException::class);

    it('describes lengths of time to two units', function (int $seconds, string $words) {
        expect(KeySetAdminSection::describeSeconds($seconds))->toBe($words);
    })->with([
        [30, 'less than a minute'],
        [60, '1 minute'],
        [3600 + 120, '1 hour 2 minutes'],
        [86400 * 3 + 300, '3 days'],
        [86400 + 3600 * 5 + 59, '1 day 5 hours'],
    ]);

    it('refuses an action prefix that is not a plain slug', function () {
        new KeySetAdminSection($this->keys, 'bad prefix!', 'https://example.test/');
    })->throws(InvalidArgumentException::class);
});
