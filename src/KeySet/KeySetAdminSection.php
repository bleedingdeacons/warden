<?php

declare(strict_types=1);

namespace Warden\KeySet;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * The API-keys panel for a consumer's own admin page: a table of the keys
 * with each one's status, time left before it switches itself off, auto-
 * disable period and Enable / Disable / Revoke buttons, and a form to add a
 * key with a label and a period. A new key is shown once.
 *
 * Built as {@see \Warden\SingleKey\SingleKeyAdminSection} is: a section the
 * page renders where it belongs, whose buttons post to admin-post.php, so it
 * may sit outside the page's own settings form. Call {@see register()} once
 * from the consumer's admin boot. Each handler checks the capability and the
 * nonce, does the work and redirects back to $returnUrl; the hooked closure
 * then exits, the handler itself does not, so tests can call it.
 *
 * The new key is held in a per-user transient for one minute, enough to
 * survive the redirect, and deleted by the render that shows it.
 */
final class KeySetAdminSection
{
    /** Auto-disable periods offered, in seconds => label order. 0 is never. */
    public const AUTO_DISABLE_CHOICES = [3600, 8 * 3600, 86400, 7 * 86400, 30 * 86400, 90 * 86400, 365 * 86400, 0];

    /** The period a new key starts with: thirty days. */
    public const DEFAULT_AUTO_DISABLE = 30 * 86400;

    /**
     * @param string $actionPrefix Prefixes the admin-post actions and the
     *                             transient, e.g. "sentinel_mcp".
     * @param string $returnUrl    Where the handlers redirect afterwards.
     */
    public function __construct(
        private readonly KeySet $keys,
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
        foreach ($this->handlers() as $action => $handler) {
            add_action('admin_post_' . $action, function () use ($handler): void {
                $this->{$handler}();
                exit;
            });
        }
    }

    /** @return array<string, string> action => handler method */
    public function handlers(): array
    {
        return [
            $this->action('add') => 'handleAdd',
            $this->action('enable') => 'handleEnable',
            $this->action('disable') => 'handleDisable',
            $this->action('revoke') => 'handleRevoke',
            $this->action('auto_disable') => 'handleAutoDisable',
        ];
    }

    /**
     * The admin-post action for one of the panel's buttons: "add", "enable",
     * "disable", "revoke" or "auto_disable", e.g. "sentinel_mcp_add_key".
     */
    public function action(string $verb): string
    {
        return $this->actionPrefix . '_' . $verb . '_key';
    }

    /**
     * The key minted on this user's last Add, if not yet shown, and forget it
     * so it is shown only once; '' otherwise. A page that also wants the key
     * elsewhere (a ready-to-paste command) takes it first and passes it to
     * render().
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
     * A period from a form, as one of AUTO_DISABLE_CHOICES; the default when
     * it is not one of them.
     */
    public static function autoDisableChoice(mixed $value): int
    {
        $seconds = is_numeric($value) ? (int) $value : -1;

        return in_array($seconds, self::AUTO_DISABLE_CHOICES, true) ? $seconds : self::DEFAULT_AUTO_DISABLE;
    }

    /**
     * A length of time in words, to the two largest units: "6 days 3 hours",
     * "45 minutes", "less than a minute"; "never" for 0 when $zeroIsNever.
     */
    public static function describeSeconds(int $seconds, bool $zeroIsNever = false): string
    {
        if ($seconds <= 0) {
            return $zeroIsNever ? __('never', 'warden') : __('less than a minute', 'warden');
        }

        $units = [
            [86400, static fn (int $n): string => sprintf(_n('%d day', '%d days', $n, 'warden'), $n)],
            [3600, static fn (int $n): string => sprintf(_n('%d hour', '%d hours', $n, 'warden'), $n)],
            [60, static fn (int $n): string => sprintf(_n('%d minute', '%d minutes', $n, 'warden'), $n)],
        ];

        $parts = [];

        foreach ($units as [$size, $words]) {
            $count = intdiv($seconds, $size);

            if ($count > 0) {
                $parts[] = $words($count);
                $seconds -= $count * $size;
            } elseif ($parts !== []) {
                break;
            }

            if (count($parts) === 2) {
                break;
            }
        }

        return $parts === [] ? __('less than a minute', 'warden') : implode(' ', $parts);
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
        $now = $this->keys->now();

        if ($newKey !== '') {
            echo '<div class="notice notice-success inline"><p><strong>'
                . esc_html__('Your new API key — copy it now, it will not be shown again:', 'warden')
                . '</strong></p><p><code style="user-select:all;font-size:14px;">'
                . esc_html($newKey)
                . '</code></p></div>';
        }

        $records = $this->keys->all();

        if ($records === []) {
            echo '<p>' . esc_html__('No keys have been added. Until one is, every request is refused.', 'warden') . '</p>';
        } else {
            echo '<table class="widefat striped" style="max-width:1100px;"><thead><tr>'
                . '<th>' . esc_html__('Label', 'warden') . '</th>'
                . '<th>' . esc_html__('Key', 'warden') . '</th>'
                . '<th>' . esc_html__('Status', 'warden') . '</th>'
                . '<th>' . esc_html__('Auto-disable after', 'warden') . '</th>'
                . '<th>' . esc_html__('Created (UTC)', 'warden') . '</th>'
                . '<th>' . esc_html__('Last used (UTC)', 'warden') . '</th>'
                . '<th></th>'
                . '</tr></thead><tbody>';

            foreach ($records as $record) {
                $this->renderRow($record, $now);
            }

            echo '</tbody></table>';
        }

        $this->renderAddForm();
    }

    public function handleAdd(): void
    {
        $this->authorise($this->action('add'));

        if ($this->keys->isFull()) {
            wp_die(esc_html(sprintf(
                /* translators: %d: how many keys may be held */
                __('There are already %d keys. Revoke one before adding another.', 'warden'),
                KeySet::MAX_KEYS
            )));
        }

        [$key] = $this->keys->issue(
            $this->posted('label'),
            self::autoDisableChoice($this->posted('auto_disable_after'))
        );

        set_transient($this->transientName(), $key, MINUTE_IN_SECONDS);

        wp_safe_redirect($this->returnUrl);
    }

    public function handleEnable(): void
    {
        $this->authorise($this->action('enable'));
        $this->keys->enable($this->postedId());
        wp_safe_redirect($this->returnUrl);
    }

    public function handleDisable(): void
    {
        $this->authorise($this->action('disable'));
        $this->keys->disable($this->postedId());
        wp_safe_redirect($this->returnUrl);
    }

    public function handleRevoke(): void
    {
        $this->authorise($this->action('revoke'));
        $this->keys->revoke($this->postedId());
        wp_safe_redirect($this->returnUrl);
    }

    public function handleAutoDisable(): void
    {
        $this->authorise($this->action('auto_disable'));
        $this->keys->setAutoDisableAfter(
            $this->postedId(),
            self::autoDisableChoice($this->posted('auto_disable_after'))
        );
        wp_safe_redirect($this->returnUrl);
    }

    private function renderRow(KeyRecord $record, int $now): void
    {
        $status = $record->status($now);
        $left = $record->secondsLeft($now);

        $statusText = match ($status) {
            KeyRecord::STATUS_DISABLED => '<strong>' . esc_html__('Disabled', 'warden') . '</strong>',
            KeyRecord::STATUS_TIMED_OUT => '<strong>' . esc_html__('Disabled automatically', 'warden') . '</strong><br />'
                . esc_html(sprintf(
                    /* translators: %s: when (UTC) */
                    __('at %s', 'warden'),
                    $record->disablesAt
                ))
                . '<br />' . esc_html__('Enable restarts the timer.', 'warden'),
            default => '<strong style="color:#008a20;">' . esc_html__('Enabled', 'warden') . '</strong><br />'
                . ($left === null
                    ? esc_html__('never disables itself', 'warden')
                    : esc_html(sprintf(
                        /* translators: %s: how long, e.g. "6 days 3 hours" */
                        __('%s left', 'warden'),
                        self::describeSeconds($left)
                    ))),
        };

        echo '<tr>'
            . '<td>' . ($record->label === '' ? '—' : esc_html($record->label)) . '</td>'
            . '<td><code>' . esc_html($record->displayPrefix) . '…</code></td>'
            . '<td>' . $statusText . '</td>'
            . '<td>';
        $this->renderPeriodForm($record);
        echo '</td>'
            . '<td>' . esc_html($record->createdAt) . '</td>'
            . '<td>' . ($record->lastUsedAt === '' ? esc_html__('never', 'warden') : esc_html($record->lastUsedAt)) . '</td>'
            . '<td style="white-space:nowrap;">';

        if ($status === KeyRecord::STATUS_ACTIVE) {
            $this->renderKeyButton('disable', $record, __('Disable', 'warden'));
        } else {
            $this->renderKeyButton('enable', $record, __('Enable', 'warden'));
        }

        $this->renderKeyButton(
            'revoke',
            $record,
            __('Revoke', 'warden'),
            __('Revoke this key for good? Anything using it stops working.', 'warden')
        );

        echo '</td></tr>';
    }

    private function renderPeriodForm(KeyRecord $record): void
    {
        $this->openForm($this->action('auto_disable'));
        echo '<input type="hidden" name="key_id" value="' . esc_attr($record->id) . '" />';
        $this->renderPeriodSelect($record->autoDisableAfter, 'warden-auto-disable-' . $record->id);
        submit_button(__('Set', 'warden'), 'small', 'submit', false);
        echo '</form>';
    }

    private function renderAddForm(): void
    {
        if ($this->keys->isFull()) {
            echo '<p>' . esc_html(sprintf(
                /* translators: %d: how many keys may be held */
                __('This site holds the most keys allowed (%d). Revoke one to add another.', 'warden'),
                KeySet::MAX_KEYS
            )) . '</p>';

            return;
        }

        echo '<h3>' . esc_html__('Add a key', 'warden') . '</h3>';
        $this->openForm($this->action('add'));
        echo '<p><label for="warden-new-key-label">' . esc_html__('Label', 'warden') . '</label> '
            . '<input type="text" id="warden-new-key-label" name="label" class="regular-text" maxlength="' . KeySet::MAX_LABEL_LENGTH . '" '
            . 'placeholder="' . esc_attr__('e.g. Dave\'s laptop', 'warden') . '" required /></p>';
        echo '<p><label for="warden-new-key-period">' . esc_html__('Disable automatically after', 'warden') . '</label> ';
        $this->renderPeriodSelect(self::DEFAULT_AUTO_DISABLE, 'warden-new-key-period');
        echo '</p><p class="description">'
            . esc_html__('Counted from when the key is added or last enabled. A key that disables itself stays off until you press Enable, which starts the full period again.', 'warden')
            . '</p>';
        submit_button(__('Add API key', 'warden'), 'secondary', 'submit', false);
        echo '</form>';
    }

    private function renderPeriodSelect(int $current, string $id): void
    {
        $choices = self::AUTO_DISABLE_CHOICES;

        if (!in_array($current, $choices, true)) {
            // A period set outside this panel (an imported key) stays shown.
            array_unshift($choices, $current);
        }

        echo '<select name="auto_disable_after" id="' . esc_attr($id) . '">';

        foreach ($choices as $seconds) {
            echo '<option value="' . esc_attr((string) $seconds) . '"' . selected($current, $seconds, false) . '>'
                . esc_html(self::describeSeconds($seconds, true))
                . '</option>';
        }

        echo '</select> ';
    }

    private function renderKeyButton(string $verb, KeyRecord $record, string $label, string $confirm = ''): void
    {
        $this->openForm($this->action($verb), $confirm);
        echo '<input type="hidden" name="key_id" value="' . esc_attr($record->id) . '" />';
        submit_button($label, $verb === 'revoke' ? 'delete small' : 'secondary small', 'submit', false);
        echo '</form>';
    }

    private function openForm(string $action, string $confirm = ''): void
    {
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline-block;margin-right:6px;"'
            . ($confirm === '' ? '' : ' onsubmit="return confirm(\'' . esc_js($confirm) . '\');"')
            . '>';
        wp_nonce_field($action);
        echo '<input type="hidden" name="action" value="' . esc_attr($action) . '" />';
    }

    private function authorise(string $action): void
    {
        if (!current_user_can($this->capability)) {
            wp_die(esc_html__('You do not have permission to manage these API keys.', 'warden'));
        }

        check_admin_referer($action);
    }

    private function posted(string $field): string
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- authorise() checked the nonce.
        $value = $_POST[$field] ?? '';

        return is_string($value) ? sanitize_text_field(wp_unslash($value)) : '';
    }

    private function postedId(): string
    {
        $id = $this->posted('key_id');

        return preg_match('/\A[0-9a-f]{16}\z/', $id) === 1 ? $id : '';
    }

    private function transientName(): string
    {
        return $this->actionPrefix . '_new_key_' . get_current_user_id();
    }
}
