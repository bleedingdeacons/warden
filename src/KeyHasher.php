<?php

declare(strict_types=1);

namespace Warden;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Hashes API keys with Argon2id.
 *
 * The parameters are the ones Integrity, Promises and Sentinel each used
 * before Warden existed, so every hash already stored keeps verifying —
 * password_verify() reads the parameters out of the hash anyway, so changing
 * these would only affect hashes made afterwards.
 *
 * Argon2id at 64 MiB is deliberately slow (around 100 ms, more on shared
 * hosting). An API key is high-entropy, so this is not protecting a weak
 * secret from a dictionary; it is protecting a stolen database dump from
 * being turned into working keys cheaply. The cost is why callers should
 * check a key once per request — see {@see OncePerRequest}.
 */
final class KeyHasher
{
    public const MEMORY_COST = 65536;
    public const TIME_COST = 4;
    public const THREADS = 1;

    public function hash(string $key): string
    {
        return password_hash($key, PASSWORD_ARGON2ID, [
            'memory_cost' => self::MEMORY_COST,
            'time_cost' => self::TIME_COST,
            'threads' => self::THREADS,
        ]);
    }
}
