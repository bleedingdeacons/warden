<?php

declare(strict_types=1);

namespace Warden\SingleKey;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * The API-key panel for a consumer's own admin page: which key is live, the
 * new key shown once, and Generate / Regenerate / Revoke buttons.
 *
 * <b>A section, not a page</b>, as Guardian's ProviderCredentialsSection is.
 * The page keeps its menu entry and its other settings, and calls
 * {@see render()} where the panel belongs. The panel's buttons post to
 * admin-post.php rather than to the page's own form, so it may be rendered
 * outside that form (HTML forms cannot nest).
 *
 * Call {@see register()} once from the consumer's admin boot to hook the two
 * handlers. Each handler checks the capability and nonce, does the work and
 * redirects back to $returnUrl; the hooked closure then exits. The handlers
 * themselves stop short of exit so they can be tested by calling them.
 *
 * <b>The new key is shown once.</b> It is held in a per-user transient for
 * one minute — just long enough to survive the redirect — and deleted by the
 * render that shows it. Storing it any longer would undo hashing it.
 */
final class SingleKeyAdminSection
{
    /**
     * @param string $actionPrefix Prefixes the admin-post actions and the
     *                             transient, e.g. "sentinel_mcp".
     * @param string $returnUrl    Where the handlers redirect afterwards.
     */
    public function __construct(
        private readonly SingleKey $key,
        private readonly string $actionPrefix,
        private readonly string $returnUrl,
        private readonly string $capability = 'manage_options',
    ) {
        if (preg_match('/\A[a-z0-9_]{1,40}\z/', $actionPrefix) !== 1) {
            throw new \InvalidArgumentException(sprintf(
                'The action prefix is up to 40 lower-case letters, digits and underscores; got "%s".',
                $actionPrefix
            ));
        }
    }

    public function register(): void
    {
        add_action('admin_post_' . $this->generateAction(), function (): void {
            $this->handleGenerate();
            exit;
        });

        add_action('admin_post_' . $this->revokeAction(), function (): void {
            $this->handleRevoke();
            exit;
        });
    }

    public function generateAction(): string
    {
        return $this->actionPrefix . '_generate_key';
    }

    public function revokeAction(): string
    {
        return $this->actionPrefix . '_revoke_key';
    }

    /**
     * The key minted on this user's last Generate, if not yet shown, and
     * forget it so it is shown only once; '' otherwise.
     *
     * render() calls this itself. A page that also wants the key elsewhere —
     * Sentinel puts it into a ready-to-paste `claude mcp add` command — takes
     * it first and passes it to render().
     */
    public function takeNewKey(): string
    {
        $transient = $this->transientName();
        $key = get_transient($transient);

        if (!is_string($key) || $key === '') {
            return '';
        }

        delete_transient($transient);

        return $key;
    }

    /**
     * Print the panel.
     *
     * @param string|null $newKey The key to show, when the page already took
     *                            it with takeNewKey(); null to take it here.
     */
    public function render(?string $newKey = null): void
    {
        $newKey ??= $this->takeNewKey();

        if ($newKey !== '') {
            echo '<div class="notice notice-success inline"><p><strong>'
                . esc_html__('Your new API key — copy it now, it will not be shown again:', 'warden')
                . '</strong></p><p><code style="user-select:all;font-size:14px;">'
                . esc_html($newKey)
                . '</code></p></div>';
        }

        if (!$this->key->isIssued()) {
            echo '<p>' . esc_html__('No key has been generated. Until one is, every request is refused.', 'warden') . '</p>';
        } else {
            echo '<p>' . sprintf(
                /* translators: 1: the first characters of the key, 2: when it was issued (UTC) */
                esc_html__('Active key %1$s… created %2$s UTC. Generating a new key immediately invalidates this one.', 'warden'),
                '<code>' . esc_html($this->key->displayPrefix()) . '</code>',
                esc_html($this->key->createdAt())
            ) . '</p>';
        }

        $this->renderButton(
            $this->generateAction(),
            $this->key->isIssued() ? __('Regenerate API key', 'warden') : __('Generate API key', 'warden')
        );

        if ($this->key->isIssued()) {
            $this->renderButton($this->revokeAction(), __('Revoke API key', 'warden'));
        }
    }

    public function handleGenerate(): void
    {
        $this->authorise($this->generateAction());

        set_transient($this->transientName(), $this->key->generate(), MINUTE_IN_SECONDS);

        wp_safe_redirect($this->returnUrl);
    }

    public function handleRevoke(): void
    {
        $this->authorise($this->revokeAction());

        $this->key->revoke();

        wp_safe_redirect($this->returnUrl);
    }

    private function authorise(string $action): void
    {
        if (!current_user_can($this->capability)) {
            wp_die(esc_html__('You do not have permission to manage this API key.', 'warden'));
        }

        check_admin_referer($action);
    }

    private function transientName(): string
    {
        return $this->actionPrefix . '_new_key_' . get_current_user_id();
    }

    private function renderButton(string $action, string $label): void
    {
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline-block;margin-right:8px;">';
        wp_nonce_field($action);
        echo '<input type="hidden" name="action" value="' . esc_attr($action) . '" />';
        submit_button($label, 'secondary', 'submit', false);
        echo '</form>';
    }
}
