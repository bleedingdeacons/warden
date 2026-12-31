<?php

declare(strict_types=1);

use BleedingDeacons\WpMocks\WpState;
use Warden\FailureThrottle;

function throttleAt(int &$now, string $name = 'test', int $max = 3, int $window = 900): FailureThrottle
{
    return new FailureThrottle($name, $max, $window, function () use (&$now): int {
        return $now;
    });
}

describe('FailureThrottle', function () {
    beforeEach(function () {
        $this->now = 1_800_000_000;
    });

    afterEach(function () {
        unset($_SERVER['REMOTE_ADDR']);
    });

    it('lets a client through until its budget is spent', function () {
        $throttle = throttleAt($this->now);

        $throttle->penalise('203.0.113.7');
        $throttle->penalise('203.0.113.7');

        expect($throttle->isBlocked('203.0.113.7'))->toBeFalse();

        $throttle->penalise('203.0.113.7');

        expect($throttle->isBlocked('203.0.113.7'))->toBeTrue()
            ->and($throttle->failures('203.0.113.7'))->toBe(3);
    });

    it('says which failure spent the budget, once', function () {
        $throttle = throttleAt($this->now);

        expect([
            $throttle->penalise('203.0.113.7'),
            $throttle->penalise('203.0.113.7'),
            $throttle->penalise('203.0.113.7'),
            $throttle->penalise('203.0.113.7'),
        ])->toBe([false, false, true, false]);
    });

    it('counts each address apart', function () {
        $throttle = throttleAt($this->now, max: 1);

        $throttle->penalise('203.0.113.7');

        expect($throttle->isBlocked('203.0.113.7'))->toBeTrue()
            ->and($throttle->isBlocked('203.0.113.8'))->toBeFalse()
            ->and($throttle->isBlocked('2001:db8::1'))->toBeFalse();
    });

    it('counts each named throttle apart', function () {
        $sentinel = throttleAt($this->now, 'sentinel_mcp', 1);
        $promises = throttleAt($this->now, 'promises_mcp', 1);

        $sentinel->penalise('203.0.113.7');

        expect($sentinel->isBlocked('203.0.113.7'))->toBeTrue()
            ->and($promises->isBlocked('203.0.113.7'))->toBeFalse();
    });

    it('starts afresh when the window turns', function () {
        $this->now = 900 * 2_000_000;
        $throttle = throttleAt($this->now, max: 1);

        $throttle->penalise('203.0.113.7');
        $this->now += 899;

        expect($throttle->isBlocked('203.0.113.7'))->toBeTrue();

        $this->now += 1;

        expect($throttle->isBlocked('203.0.113.7'))->toBeFalse();
    });

    it('says how long until the window turns', function () {
        $this->now = 900 * 2_000_000 + 600;

        expect(throttleAt($this->now)->retryAfter())->toBe(300);
    });

    it('stores a count that outlives its window, keyed without the raw address', function () {
        $throttle = throttleAt($this->now);
        $throttle->penalise('203.0.113.7');

        $names = array_keys(WpState::$transients);

        expect($names)->toHaveCount(1)
            ->and($names[0])->toStartWith('warden_fail_test_')
            ->and($names[0])->not->toContain('203.0.113.7')
            ->and(strlen($names[0]))->toBeLessThanOrEqual(172);
    });

    it('refuses a name that would not make a clean transient name', function (string $name) {
        expect(fn () => new FailureThrottle($name))->toThrow(InvalidArgumentException::class);
    })->with(['', 'Sentinel', 'has space', 'dash-ed', str_repeat('a', 33)]);

    it('refuses a budget or window under one', function () {
        expect(fn () => new FailureThrottle('x', 0))->toThrow(InvalidArgumentException::class)
            ->and(fn () => new FailureThrottle('x', 1, 0))->toThrow(InvalidArgumentException::class);
    });

    it('uses the real clock by default', function () {
        $throttle = new FailureThrottle('x');

        expect($throttle->retryAfter())->toBeGreaterThan(0)->toBeLessThanOrEqual(FailureThrottle::DEFAULT_WINDOW_SECONDS);
    });

    it('reads the client address from REMOTE_ADDR', function () {
        $_SERVER['REMOTE_ADDR'] = ' 2001:db8::1 ';

        expect(FailureThrottle::clientIp())->toBe('2001:db8::1');
    });

    it('answers empty for a missing or malformed address', function () {
        expect(FailureThrottle::clientIp())->toBe('');

        $_SERVER['REMOTE_ADDR'] = 'not an address';

        expect(FailureThrottle::clientIp())->toBe('');
    });

    it('ignores forwarding headers a client can write', function () {
        $_SERVER['REMOTE_ADDR'] = '203.0.113.7';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.1';

        try {
            expect(FailureThrottle::clientIp())->toBe('203.0.113.7');
        } finally {
            unset($_SERVER['HTTP_X_FORWARDED_FOR']);
        }
    });

    /*
     * Without an object cache the database does the counting.
     */
    describe('without an object cache', function () {
        beforeEach(function () {
            $GLOBALS['no_object_cache'] = true;
            $this->realWpdb = $GLOBALS['wpdb'] ?? null;
            $this->db = new \BleedingDeacons\WpMocks\Doubles\FakeWpdb();
            $GLOBALS['wpdb'] = $this->db;
        });

        afterEach(function () {
            unset($GLOBALS['no_object_cache']);
            $GLOBALS['wpdb'] = $this->realWpdb;
        });

        it('has the database add to the count, and goes by what it answers', function (int|false $rows, int $count, bool $spent) {
            $this->db->queryResult = $rows;
            $this->db->insert_id = $count;

            expect(throttleAt($this->now)->penalise('203.0.113.7'))->toBe($spent)
                ->and($this->db->queries)->toHaveCount(1)
                ->and($this->db->lastQuery())->toContain("'_transient_warden_fail_test_", 'LAST_INSERT_ID(option_value + 1)');
        })->with([
            'the first of all'      => [1, 3, false],
            'the last of the budget' => [2, 3, true],
            'one after'             => [2, 4, false],
            'not stored'            => [false, 3, false],
        ]);

        it('forgets what this request had read of the count', function () {
            $throttle = throttleAt($this->now);
            $throttle->penalise('203.0.113.7');
            $name = str_replace('_transient_timeout_', '_transient_', (string) array_key_first(WpState::$options));
            wp_cache_set($name, '1', 'options');
            wp_cache_set('notoptions', [$name => true, 'other' => true], 'options');

            $throttle->penalise('203.0.113.7');

            expect(wp_cache_get($name, 'options'))->toBeFalse()
                ->and(wp_cache_get('notoptions', 'options'))->toBe(['other' => true]);
        });
    });
});
