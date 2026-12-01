<?php

declare(strict_types=1);

namespace Warden;

if (!defined('ABSPATH')) {
    exit;
}

use WP_REST_Request;

/**
 * The API key a client sent.
 *
 * `Authorization: Bearer <key>` first, `X-API-Key: <key>` second. The second
 * exists because some hosts strip Authorization before PHP sees it (CGI
 * setups that do not pass it through).
 */
final class PresentedKey
{
    /**
     * The key on a REST request, or '' when none was sent.
     */
    public static function fromRequest(WP_REST_Request $request): string
    {
        $authorization = $request->get_header('Authorization');
        $apiKey = $request->get_header('X-API-Key');

        return self::fromHeaders(
            is_string($authorization) ? $authorization : null,
            is_string($apiKey) ? $apiKey : null,
        );
    }

    /**
     * The key from raw header values, for callers outside the REST API.
     */
    public static function fromHeaders(?string $authorization, ?string $apiKey): string
    {
        if ($authorization !== null && preg_match('/^Bearer\s+(.+)$/i', trim($authorization), $matches) === 1) {
            return trim($matches[1]);
        }

        return $apiKey !== null ? trim($apiKey) : '';
    }
}
