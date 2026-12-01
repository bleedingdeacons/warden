<?php

declare(strict_types=1);

namespace Warden;

if (!defined('ABSPATH')) {
    exit;
}

use WP_Error;
use WP_REST_Request;

/**
 * A permission_callback that does its work once per request.
 *
 * WordPress calls a route's permission_callback more than once for one
 * request. respond_to_request() calls it to decide whether to dispatch; then
 * rest_send_allow_header(), on rest_post_dispatch, calls the callback of
 * every handler on the matched route again — with the same request object —
 * to work out the Allow header. A check that verifies a key, counts a rate
 * limit or writes an audit row therefore did all of that two or three times.
 * Integrity, Promises and Sentinel all did (integrity#90).
 *
 * Wrap the check in this and pass the wrapper as the permission_callback:
 *
 *     $permission = new OncePerRequest([$this, 'judge']);
 *     register_rest_route('x/v1', '/thing', [
 *         'methods' => 'POST',
 *         'callback' => [$this, 'handle'],
 *         'permission_callback' => $permission,
 *     ]);
 *
 * Verdicts are keyed by the request object in a WeakMap, so each lives
 * exactly as long as its request. A different request object — a batch
 * sub-request, an internal rest_do_request() — is judged afresh.
 *
 * Share one instance across every route the check guards; the cache is per
 * instance.
 */
final class OncePerRequest
{
    /** @var callable(WP_REST_Request): (bool|WP_Error) */
    private $check;

    /** @var \WeakMap<WP_REST_Request, bool|WP_Error> */
    private \WeakMap $verdicts;

    /**
     * @param callable(WP_REST_Request): (bool|WP_Error) $check
     */
    public function __construct(callable $check)
    {
        $this->check = $check;
        $this->verdicts = new \WeakMap();
    }

    public function __invoke(WP_REST_Request $request): bool|WP_Error
    {
        if (isset($this->verdicts[$request])) {
            return $this->verdicts[$request];
        }

        $verdict = ($this->check)($request);
        $this->verdicts[$request] = $verdict;

        return $verdict;
    }
}
