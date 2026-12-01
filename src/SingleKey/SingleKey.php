<?php

declare(strict_types=1);

namespace Warden\SingleKey;

if (!defined('ABSPATH')) {
    exit;
}

use Warden\KeyFormat;
use Warden\KeyHasher;
use Warden\KeyVerifier;

/**
 * One API key guarding one endpoint: issue it, revoke it, check it.
 *
 * For a consumer with one kind of client configured once by the admin who
 * generated the key — Promises' and Sentinel's MCP servers. A consumer that
 * needs several keys with different reach keeps its own table and uses
 * {@see KeyFormat}, {@see KeyHasher} and {@see KeyVerifier} directly, as
 * Integrity does.
 *
 * The plain key exists once, as generate()'s return value. Only its hash is
 * stored, and with no key issued every check fails — an unconfigured
 * consumer is a closed door.
 */
final class SingleKey
{
    private readonly KeyHasher $hasher;
    private readonly KeyVerifier $verifier;

    public function __construct(
        private readonly SingleKeyStorage $storage,
        private readonly KeyFormat $format,
        ?KeyHasher $hasher = null,
        ?KeyVerifier $verifier = null,
    ) {
        $this->hasher = $hasher ?? new KeyHasher();
        $this->verifier = $verifier ?? new KeyVerifier($this->hasher);
    }

    /**
     * Issue a new key, replacing any before it, and return it in plain text.
     *
     * The previous key stops working the moment this returns, so generating
     * is also how a key is rotated.
     */
    public function generate(): string
    {
        $key = $this->format->generate();

        $this->storage->storeKey(
            $this->hasher->hash($key),
            $this->format->displayPrefix($key),
            gmdate('Y-m-d H:i:s'),
        );

        return $key;
    }

    /**
     * Forget the key. Every check fails afterwards.
     */
    public function revoke(): void
    {
        $this->storage->clearKey();
    }

    public function isIssued(): bool
    {
        return $this->storage->keyHash() !== '';
    }

    /** The first characters of the issued key; '' when none. */
    public function displayPrefix(): string
    {
        return $this->storage->keyDisplayPrefix();
    }

    /** When the key was issued, "Y-m-d H:i:s" UTC; '' when none. */
    public function createdAt(): string
    {
        return $this->storage->keyCreatedAt();
    }

    /**
     * Whether the presented key is the issued one.
     *
     * A string that is not shaped like a key is refused at once, costing no
     * Argon2id time. Anything key-shaped costs one full verify whether or not
     * a key is issued, so a caller cannot tell "no key configured" from
     * "wrong key" by timing.
     */
    public function verify(string $presented): bool
    {
        if (!$this->format->looksLikeKey($presented)) {
            return false;
        }

        $hash = $this->storage->keyHash();

        return $this->verifier->verify($presented, $hash === '' ? [] : [$hash], 1) === 0;
    }
}
