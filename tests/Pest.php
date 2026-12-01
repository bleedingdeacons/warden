<?php

declare(strict_types=1);

// Pest configuration.
//
// Every test runs on wp-mocks' TestCase, which sets Brain Monkey up and tears
// it down around each test and resets WpState (options, transients,
// redirects) between them.

use BleedingDeacons\WpMocks\TestCase;

pest()->extend(TestCase::class)->in('Unit');

/**
 * Runs $render inside an output buffer and returns what it printed.
 */
function captureOutput(callable $render): string
{
    ob_start();

    try {
        $render();
    } finally {
        $html = (string) ob_get_clean();
    }

    return $html;
}
