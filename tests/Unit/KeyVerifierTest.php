<?php

declare(strict_types=1);

use Warden\KeyHasher;
use Warden\KeyVerifier;

/*
 * Real Argon2id throughout. It is slow on purpose; the suite pays for a
 * handful of hashes rather than faking the one thing worth testing.
 */

beforeEach(function () {
    $this->hasher = new KeyHasher();
});

it('hashes with the parameters every stored hash already uses', function () {
    $info = password_get_info($this->hasher->hash('k'));

    expect($info['algoName'])->toBe('argon2id')
        ->and($info['options'])->toBe(['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 1]);
});

it('verifies a hash made before Warden existed', function () {
    // Exactly what Integrity's, Promises' and Sentinel's own hashKey() did.
    $legacy = password_hash('int_abc', PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 1]);

    expect((new KeyVerifier())->verify('int_abc', [$legacy]))->toBe(0);
});

it('answers the index of the matching hash', function () {
    $hashes = [$this->hasher->hash('one'), $this->hasher->hash('two')];

    expect((new KeyVerifier($this->hasher))->verify('two', $hashes))->toBe(1);
});

it('answers null when nothing matches, including with no candidates', function () {
    $verifier = new KeyVerifier($this->hasher);

    expect($verifier->verify('three', [$this->hasher->hash('one')]))->toBeNull()
        ->and($verifier->verify('three', []))->toBeNull()
        ->and($verifier->verify('', [$this->hasher->hash('')]))->toBeNull();
});

it('never matches an empty stored hash', function () {
    expect((new KeyVerifier($this->hasher))->verify('anything', ['']))->toBeNull();
});

it('spends at least the minimum number of verifies, hit or miss', function () {
    // The dummy hash is the only thing the padding path hashes, so counting
    // the hasher's calls counts nothing useful; time is what is equalised.
    // Measure it instead, loosely: eight verifies take several times one.
    $verifier = new KeyVerifier($this->hasher);
    $hash = $this->hasher->hash('k');
    $verifier->verify('warm-up', [], 1);

    $t = microtime(true);
    $verifier->verify('k', [$hash], 1);
    $one = microtime(true) - $t;

    $t = microtime(true);
    $verifier->verify('k', [$hash], 8);
    $eight = microtime(true) - $t;

    expect($eight)->toBeGreaterThan($one * 4);
});
