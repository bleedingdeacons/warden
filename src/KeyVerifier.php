<?php

declare(strict_types=1);

namespace Warden;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Checks a presented key against stored hashes at a fixed cost.
 *
 * Integrity's verify loop, made general. Without a fixed cost, how long a
 * check takes says something it should not: a miss with no candidates
 * returns in microseconds while a hit spends ~100 ms in password_verify(),
 * and a table lookup by prefix leaks how many keys share that prefix.
 *
 * So every call runs at least $minimumVerifies password_verify() calls, real
 * or padding, and never stops early on a match. A consumer with one key
 * passes one hash (or none) and a minimum of 1; Integrity passes the rows
 * that share the key's prefix and a minimum of 8.
 */
final class KeyVerifier
{
    private ?string $dummyHash = null;

    public function __construct(private readonly KeyHasher $hasher = new KeyHasher())
    {
    }

    /**
     * Which of $hashes the key matches.
     *
     * @param list<string> $hashes          Candidate hashes; an empty string
     *                                      never matches but still costs a
     *                                      verify.
     * @param int          $minimumVerifies Verifies to spend at the least.
     * @return int|null The index of the first matching hash, or null.
     */
    public function verify(string $key, array $hashes, int $minimumVerifies = 1): ?int
    {
        $matched = null;
        $iterations = max($minimumVerifies, count($hashes));

        for ($i = 0; $i < $iterations; $i++) {
            $hash = $hashes[$i] ?? '';

            if ($hash === '' || $key === '') {
                // Padding: the same cost as a real check, with no effect.
                password_verify($key, $this->dummyHash());
                continue;
            }

            if (password_verify($key, $hash) && $matched === null) {
                $matched = $i;
            }
        }

        return $matched;
    }

    /**
     * A well-formed hash with the hasher's parameters, made once per
     * request, so padding costs exactly what a real check costs.
     */
    private function dummyHash(): string
    {
        return $this->dummyHash ??= $this->hasher->hash('warden-timing-equalisation');
    }
}
