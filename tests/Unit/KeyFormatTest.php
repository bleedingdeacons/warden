<?php

declare(strict_types=1);

use Warden\KeyFormat;

describe('generate', function () {
    it('issues the prefix and 64 lower-case hex characters by default', function () {
        $key = (new KeyFormat('snt_'))->generate();

        expect($key)->toMatch('/\Asnt_[0-9a-f]{64}\z/');
    });

    it('issues a different key every time', function () {
        $format = new KeyFormat('snt_');

        expect($format->generate())->not->toBe($format->generate());
    });

    it('reproduces the shape Integrity has always issued', function () {
        // int_ + 32 bytes as hex, 68 characters — every key already in
        // Integrity's table has this shape, and must keep passing looksLikeKey().
        $format = new KeyFormat('int_', 32, 8);

        expect($format->length())->toBe(68)
            ->and($format->looksLikeKey('int_' . str_repeat('a', 64)))->toBeTrue();
    });
});

describe('looksLikeKey', function () {
    it('accepts what it issued', function () {
        $format = new KeyFormat('prm_');

        expect($format->looksLikeKey($format->generate()))->toBeTrue();
    });

    it('refuses anything else', function (string $candidate) {
        expect((new KeyFormat('snt_'))->looksLikeKey($candidate))->toBeFalse();
    })->with([
        'empty' => [''],
        'another prefix' => ['prm_' . str_repeat('a', 64)],
        'too short' => ['snt_' . str_repeat('a', 63)],
        'too long' => ['snt_' . str_repeat('a', 65)],
        'upper-case hex' => ['snt_' . str_repeat('A', 64)],
        'not hex' => ['snt_' . str_repeat('g', 64)],
        'trailing newline' => ['snt_' . str_repeat('a', 64) . "\n"],
    ]);
});

describe('construction', function () {
    it('refuses a prefix that is not letters and an underscore', function (string $prefix) {
        new KeyFormat($prefix);
    })->with(['snt', 'SNT_', 's_', 'toolongprefix_', 'sn1_'])
        ->throws(InvalidArgumentException::class);

    it('refuses fewer than 16 bytes', function () {
        new KeyFormat('snt_', 8);
    })->throws(InvalidArgumentException::class);

    it('refuses a display length outside the key', function (int $length) {
        new KeyFormat('snt_', 32, $length);
    })->with([3, 69])->throws(InvalidArgumentException::class);
});

it('shows only the display prefix', function () {
    $format = new KeyFormat('snt_', 32, 12);

    expect($format->displayPrefix('snt_0123456789abcdef'))->toBe('snt_01234567');
});
