<?php

declare(strict_types=1);

namespace Warden\Tests\Support;

use Warden\SingleKey\SingleKeyStorage;

/**
 * A SingleKeyStorage over three properties, standing in for a consumer's
 * settings row.
 */
final class InMemoryKeyStorage implements SingleKeyStorage
{
    public string $hash = '';
    public string $displayPrefix = '';
    public string $createdAt = '';

    public function keyHash(): string
    {
        return $this->hash;
    }

    public function keyDisplayPrefix(): string
    {
        return $this->displayPrefix;
    }

    public function keyCreatedAt(): string
    {
        return $this->createdAt;
    }

    public function storeKey(string $hash, string $displayPrefix, string $createdAt): void
    {
        $this->hash = $hash;
        $this->displayPrefix = $displayPrefix;
        $this->createdAt = $createdAt;
    }

    public function clearKey(): void
    {
        $this->hash = '';
        $this->displayPrefix = '';
        $this->createdAt = '';
    }
}
