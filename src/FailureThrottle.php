<?php

declare(strict_types=1);

namespace Warden;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Bounds how many failed key checks one client can make.
 *
 * Checking a key-shaped string costs a full Argon2id verify — 64 MiB and
 * around 100 ms — whether or not it is right; that cost is what makes a
 * stolen hash useless (see {@see KeyHasher}). It also means anyone who can
 * reach an endpoint can make the server do that work on demand, as often as
 * they like, with junk keys. This counts failures per client IP in a fixed
 * window and tells the caller to refuse further attempts, before verifying,
 * once the budget is spent.
 *
 * Integrity's PreAuthThrottle, made general: same window, same budget, same
 * transient storage. A caller with a working key never accumulates a count
 * and pays one transient read per request.
 *
 *     $throttle = new FailureThrottle('sentinel_mcp');
 *     $ip = FailureThrottle::clientIp();
 *     if ($throttle->isBlocked($ip)) {
 *         return new WP_Error('too_many_attempts', '…', ['status' => 429]);
 *     }
 *     if (!$key->verify(PresentedKey::fromRequest($request))) {
 *         $throttle->penalise($ip);
 *         return new WP_Error('unauthorized', '…', ['status' => 401]);
 *     }
 *
 * <b>Transients, not a table.</b> No consumer has to add a migration, and
 * with a persistent object cache the whole check stays in memory.
 *
 * <b>One bucket per IP, not per IP and key.</b> Someone who controls many
 * addresses is not stopped by this; it caps what any one address can cost,
 * which is the common case. A refusal here also locks out a real client
 * sharing that address until the window closes — at most fifteen minutes by
 * default — which is the trade for bounding the work.
 *
 * Added in 1.1.0. Consumers that may load alongside an older Warden check
 * class_exists(FailureThrottle::class) first.
 */
final class FailureThrottle
{
    public const DEFAULT_WINDOW_SECONDS = 900;
    public const DEFAULT_MAX_FAILURES = 20;

    private const TRANSIENT_PREFIX = 'warden_fail_';

    /** @var \Closure(): int */
    private \Closure $clock;

    /**
     * @param string $name          Names this throttle's buckets, so two
     *                              consumers on one site count apart:
     *                              lower-case letters, digits and
     *                              underscores, 1 to 32 of them.
     * @param int    $maxFailures   Failures a client may make per window.
     * @param int    $windowSeconds Length of the counting window.
     * @param (\Closure(): int)|null $clock The time; tests pass their own.
     */
    public function __construct(
        public readonly string $name,
        public readonly int $maxFailures = self::DEFAULT_MAX_FAILURES,
        public readonly int $windowSeconds = self::DEFAULT_WINDOW_SECONDS,
        ?\Closure $clock = null,
    ) {
        if (preg_match('/\A[a-z0-9_]{1,32}\z/', $name) !== 1) {
            throw new \InvalidArgumentException(sprintf(
                'A throttle name is 1 to 32 lower-case letters, digits and underscores; got "%s".',
                $name
            ));
        }

        if ($maxFailures < 1) {
            throw new \InvalidArgumentException(sprintf('A throttle needs at least one failure per window; got %d.', $maxFailures));
        }

        if ($windowSeconds < 1) {
            throw new \InvalidArgumentException(sprintf('A throttle window is at least one second; got %d.', $windowSeconds));
        }

        $this->clock = $clock ?? static fn (): int => time();
    }

    /**
     * The address the request came from: REMOTE_ADDR, or '' when unknown.
     *
     * Deliberately not X-Forwarded-For or any other header a client writes:
     * a forged header would scatter one client's failures across buckets of
     * its choosing. Behind a proxy that does not set REMOTE_ADDR to the
     * client, every request shares the proxy's bucket — still a bound on the
     * work, at the cost of locking everyone out together. Integrity, which
     * has a trusted-proxy setting, passes its own resolved address instead.
     */
    public static function clientIp(): string
    {
        $address = $_SERVER['REMOTE_ADDR'] ?? '';

        if (!is_string($address)) {
            return '';
        }

        $address = trim($address);

        return filter_var($address, FILTER_VALIDATE_IP) !== false ? $address : '';
    }

    /**
     * Whether this client has spent its budget for the current window.
     *
     * Read-only, so a request that goes on to succeed costs only this.
     */
    public function isBlocked(string $clientIp): bool
    {
        return $this->failures($clientIp) >= $this->maxFailures;
    }

    /**
     * Count one failed attempt against this client.
     *
     * Returns true when this failure is the one that spends the budget, so a
     * caller can log the moment a client is shut out once instead of logging
     * every refusal after it.
     *
     * Every failure is counted, however many arrive together. Attempts that
     * were already past isBlocked() when the budget ran out still finish.
     */
    public function penalise(string $clientIp): bool
    {
        // The name carries the window, so the entry is only ever written in
        // the window it counts and expires by itself after it.
        return $this->hit($this->transientName($clientIp), $this->windowSeconds + 60) === $this->maxFailures;
    }

    /**
     * Add one to a counter and return the new count, in a single step.
     *
     * Reading a transient and writing it back loses counts: requests that
     * arrive together all read the same number. Here the object cache, or
     * without one the database, does the adding. It is still an ordinary
     * transient: get_transient() reads it, and WordPress clears it away.
     *
     * Returns 0, which refuses nobody, when the count could not be stored.
     */
    private function hit(string $bucket, int $ttl): int
    {
        if (wp_using_ext_object_cache()) {
            wp_cache_add($bucket, 0, 'transient', $ttl);
            return (int) wp_cache_incr($bucket, 1, 'transient');
        }

        global $wpdb;

        $option = '_transient_' . $bucket;
        $rows = $wpdb->query($wpdb->prepare(
            "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, '1', 'no')
            ON DUPLICATE KEY UPDATE option_value = LAST_INSERT_ID(option_value + 1)",
            $option
        ));

        // What this request read before is out of date.
        wp_cache_delete($option, 'options');
        $missing = wp_cache_get('notoptions', 'options');
        if (is_array($missing) && isset($missing[$option])) {
            unset($missing[$option]);
            wp_cache_set('notoptions', $missing, 'options');
        }

        // One row: this call created the counter. Two: it added to it.
        if ($rows === 1) {
            add_option('_transient_timeout_' . $bucket, (string) (time() + $ttl), '', false);
            return 1;
        }

        return $rows === false ? 0 : (int) $wpdb->insert_id;
    }

    /**
     * Failures counted against this client in the current window.
     */
    public function failures(string $clientIp): int
    {
        $value = get_transient($this->transientName($clientIp));

        return is_numeric($value) ? (int) $value : 0;
    }

    /**
     * Seconds until the current window closes, for a Retry-After header.
     */
    public function retryAfter(): int
    {
        return $this->windowSeconds - (($this->clock)() % $this->windowSeconds);
    }

    /**
     * The transient holding a client's count for the current window.
     *
     * The address is hashed: it keeps IPv6 inside the option-name limit and
     * keeps raw addresses out of wp_options.
     */
    private function transientName(string $clientIp): string
    {
        $window = intdiv(($this->clock)(), $this->windowSeconds);

        return self::TRANSIENT_PREFIX . $this->name . '_' . md5($clientIp) . '_' . $window;
    }
}
