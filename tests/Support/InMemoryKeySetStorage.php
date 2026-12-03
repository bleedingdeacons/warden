<?php

declare(strict_types=1);

namespace Warden\Tests\Support;

use Warden\KeySet\KeySetStorage;

/**
 * A KeySetStorage over one array, standing in for a field of a consumer's
 * settings option. Counts writes, so tests can see when one is skipped.
 */
final class InMemoryKeySetStorage implements KeySetStorage
{
    /** @var list<array<mixed>> */
    public array $records = [];

    public int $writes = 0;

    public function keyRecords(): array
    {
        return $this->records;
    }

    public function storeKeyRecords(array $records): void
    {
        $this->records = $records;
        $this->writes++;
    }
}
