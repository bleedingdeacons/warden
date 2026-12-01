<?php

declare(strict_types=1);

use BleedingDeacons\WpMocks\Exceptions\WpDieException;
use BleedingDeacons\WpMocks\WpState;
use Warden\KeyFormat;
use Warden\SingleKey\SingleKey;
use Warden\SingleKey\SingleKeyAdminSection;
use Warden\Tests\Support\InMemoryKeyStorage;

use function Brain\Monkey\Functions\when;

beforeEach(function () {
    $this->storage = new InMemoryKeyStorage();
    $this->key = new SingleKey($this->storage, new KeyFormat('snt_'));
});

describe('SingleKey', function () {
    it('issues a key, keeping only its hash, display prefix and time', function () {
        $key = $this->key->generate();

        expect($key)->toMatch('/\Asnt_[0-9a-f]{64}\z/')
            ->and($this->storage->hash)->toStartWith('$argon2id$')
            ->and($this->storage->hash)->not->toContain(substr($key, 12))
            ->and($this->storage->displayPrefix)->toBe(substr($key, 0, 12))
            ->and($this->storage->createdAt)->toMatch('/\A\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\z/')
            ->and($this->key->isIssued())->toBeTrue();
    });

    it('verifies the issued key and nothing else', function () {
        $key = $this->key->generate();

        expect($this->key->verify($key))->toBeTrue()
            ->and($this->key->verify('snt_' . str_repeat('0', 64)))->toBeFalse()
            ->and($this->key->verify('not-a-key'))->toBeFalse()
            ->and($this->key->verify(''))->toBeFalse();
    });

    it('refuses everything while no key is issued', function () {
        expect($this->key->isIssued())->toBeFalse()
            ->and($this->key->verify('snt_' . str_repeat('0', 64)))->toBeFalse();
    });

    it('stops the old key working when a new one is issued', function () {
        $old = $this->key->generate();
        $new = $this->key->generate();

        expect($this->key->verify($old))->toBeFalse()
            ->and($this->key->verify($new))->toBeTrue();
    });

    it('stops the key working when revoked', function () {
        $key = $this->key->generate();
        $this->key->revoke();

        expect($this->key->verify($key))->toBeFalse()
            ->and($this->storage->displayPrefix)->toBe('');
    });

    it('keeps verifying a key issued before Warden, from the same stored row', function () {
        // What Sentinel stored with its own ApiKeyManager: the same format and
        // hash, so adopting Warden moves no data.
        $legacy = 'snt_' . str_repeat('ab', 32);
        $this->storage->storeKey(
            password_hash($legacy, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 1]),
            substr($legacy, 0, 12),
            '2026-12-01 00:00:00'
        );

        expect($this->key->verify($legacy))->toBeTrue();
    });
});

describe('SingleKeyAdminSection', function () {
    beforeEach(function () {
        when('submit_button')->alias(function (string $text = ''): void {
            echo '<button>' . $text . '</button>';
        });

        $this->section = new SingleKeyAdminSection($this->key, 'sentinel_mcp', 'https://example.test/wp-admin/admin.php?page=sentinel-mcp');
    });

    it('names its actions after the prefix', function () {
        expect($this->section->generateAction())->toBe('sentinel_mcp_generate_key')
            ->and($this->section->revokeAction())->toBe('sentinel_mcp_revoke_key');
    });

    it('hooks both handlers', function () {
        $this->section->register();

        expect(has_action('admin_post_sentinel_mcp_generate_key'))->not->toBeFalse()
            ->and(has_action('admin_post_sentinel_mcp_revoke_key'))->not->toBeFalse();
    });

    it('offers to generate when there is no key', function () {
        $html = captureOutput(fn () => $this->section->render());

        expect($html)->toContain('No key has been generated')
            ->toContain('Generate API key')
            ->not->toContain('Revoke API key');
    });

    it('shows a generated key exactly once, then which key is live', function () {
        $this->section->handleGenerate();

        $first = captureOutput(fn () => $this->section->render());
        $second = captureOutput(fn () => $this->section->render());

        preg_match('/snt_[0-9a-f]{64}/', $first, $m);

        expect($m)->toHaveCount(1)
            ->and($this->key->verify($m[0]))->toBeTrue()
            ->and($second)->not->toContain($m[0])
            ->and($second)->toContain('Active key')
            ->and($second)->toContain(substr($m[0], 0, 12))
            ->and($second)->toContain('Revoke API key')
            ->and(end(WpState::$redirects))->toBe('https://example.test/wp-admin/admin.php?page=sentinel-mcp');
    });

    it('lets the page take the new key first and pass it in', function () {
        $this->section->handleGenerate();

        $key = $this->section->takeNewKey();
        $html = captureOutput(fn () => $this->section->render($key));

        expect($key)->toStartWith('snt_')
            ->and($html)->toContain($key)
            ->and($this->section->takeNewKey())->toBe('');
    });

    it('revokes', function () {
        $this->key->generate();
        $this->section->handleRevoke();

        expect($this->key->isIssued())->toBeFalse();
    });

    it('refuses both handlers without the capability', function (string $handler) {
        WpState::$userCan = false;

        $this->section->{$handler}();
    })->with(['handleGenerate', 'handleRevoke'])->throws(WpDieException::class);

    it('refuses an action prefix that is not a plain slug', function () {
        new SingleKeyAdminSection($this->key, 'bad prefix!', 'https://example.test/');
    })->throws(InvalidArgumentException::class);
});
