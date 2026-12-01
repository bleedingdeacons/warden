<?php

declare(strict_types=1);

namespace Warden\SingleKey;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Where a consumer with one API key keeps it.
 *
 * Owned by the consumer, as Guardian's CredentialStore is: Promises and
 * Sentinel already keep the key's hash, display prefix and creation time in
 * their own settings rows, and implementing this over those rows means
 * adopting Warden moves no data. An unset value reads as the empty string.
 */
interface SingleKeyStorage
{
    /** The stored Argon2id hash, or '' when no key is issued. */
    public function keyHash(): string;

    /** The first characters of the key, for display; '' when none. */
    public function keyDisplayPrefix(): string;

    /** When the key was issued, "Y-m-d H:i:s" UTC; '' when none. */
    public function keyCreatedAt(): string;

    /**
     * Replace whatever is stored with a newly issued key's record.
     *
     * @param string $createdAt "Y-m-d H:i:s", UTC.
     */
    public function storeKey(string $hash, string $displayPrefix, string $createdAt): void;

    /** Forget the key. */
    public function clearKey(): void;
}
