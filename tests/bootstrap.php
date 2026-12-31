<?php

declare(strict_types=1);

/**
 * Test bootstrap for Warden, loaded by Pest through phpunit.xml.
 *
 * WordPress stand-ins come from bleedingdeacons/wp-mocks. Its bootstrap
 * loads Patchwork before anything patchable, so nothing defining WordPress
 * functions of its own may come before the Bootstrap::load() call.
 *
 * The `rest` group supplies WP_REST_Request, which PresentedKey and
 * OncePerRequest take.
 */

use BleedingDeacons\WpMocks\Bootstrap;
use BleedingDeacons\WpMocks\WpState;

require_once __DIR__ . '/../vendor/autoload.php';

Bootstrap::load(['wordpress', 'rest']);

// The rate limit's counter.
require_once __DIR__ . '/Support/object-cache.php';

WpState::$pluginSlug = 'warden';

if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}
