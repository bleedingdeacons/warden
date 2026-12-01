<?php

declare(strict_types=1);

use Warden\OncePerRequest;
use Warden\PresentedKey;

function wardenRequest(array $headers = []): WP_REST_Request
{
    return new WP_REST_Request([], '/x/v1/thing', array_change_key_case($headers, CASE_LOWER));
}

describe('PresentedKey', function () {
    it('reads a bearer token', function () {
        expect(PresentedKey::fromRequest(wardenRequest(['Authorization' => 'Bearer  snt_abc '])))->toBe('snt_abc');
    });

    it('accepts the scheme in any case', function () {
        expect(PresentedKey::fromRequest(wardenRequest(['Authorization' => 'bearer snt_abc'])))->toBe('snt_abc');
    });

    it('falls back to X-API-Key', function () {
        expect(PresentedKey::fromRequest(wardenRequest(['X-API-Key' => ' snt_abc '])))->toBe('snt_abc');
    });

    it('prefers Authorization when both are sent', function () {
        expect(PresentedKey::fromRequest(wardenRequest(['Authorization' => 'Bearer one', 'X-API-Key' => 'two'])))->toBe('one');
    });

    it('ignores another Authorization scheme', function () {
        expect(PresentedKey::fromRequest(wardenRequest(['Authorization' => 'Basic dXNlcjpwYXNz'])))->toBe('')
            ->and(PresentedKey::fromRequest(wardenRequest(['Authorization' => 'Basic x', 'X-API-Key' => 'k'])))->toBe('k');
    });

    it('answers empty when nothing was sent', function () {
        expect(PresentedKey::fromRequest(wardenRequest()))->toBe('');
    });
});

describe('OncePerRequest', function () {
    it('judges a request once however often it is asked', function () {
        $calls = 0;
        $permission = new OncePerRequest(function () use (&$calls): bool {
            $calls++;
            return true;
        });

        $request = wardenRequest();

        // Dispatch, then rest_send_allow_header() for two handlers.
        expect([$permission($request), $permission($request), $permission($request)])->toBe([true, true, true])
            ->and($calls)->toBe(1);
    });

    it('hands back the same refusal', function () {
        $permission = new OncePerRequest(fn (): WP_Error => new WP_Error('no', 'No.', ['status' => 401]));
        $request = wardenRequest();

        expect($permission($request))->toBe($permission($request));
    });

    it('judges a different request afresh', function () {
        $calls = 0;
        $permission = new OncePerRequest(function () use (&$calls): bool {
            $calls++;
            return true;
        });

        $permission(wardenRequest());
        $permission(wardenRequest());

        expect($calls)->toBe(2);
    });

    it('passes the request to the check', function () {
        $seen = null;
        $request = wardenRequest(['X-API-Key' => 'k']);

        (new OncePerRequest(function (WP_REST_Request $r) use (&$seen): bool {
            $seen = $r;
            return true;
        }))($request);

        expect($seen)->toBe($request);
    });

    it('is callable, so it can be the permission_callback itself', function () {
        expect(is_callable(new OncePerRequest(fn (): bool => true)))->toBeTrue();
    });
});
