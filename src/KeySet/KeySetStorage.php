<?php

declare(strict_types=1);

namespace Warden\KeySet;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Where a {@see KeySet} keeps its records — in practice one field of the
 * consumer's own settings option, so the keys travel with the rest of its
 * settings and need no table of their own.
 *
 * The rows are plain arrays ({@see KeyRecord::toArray()}); storage keeps them
 * as given and returns them in the same order.
 */
interface KeySetStorage
{
    /** @return list<array<mixed>> */
    public function keyRecords(): array;

    /** @param list<array<string, mixed>> $records */
    public function storeKeyRecords(array $records): void;
}
