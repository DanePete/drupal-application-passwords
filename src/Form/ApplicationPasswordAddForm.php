<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Form;

use Drupal\application_passwords\ApplicationPasswordDisplay;
use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\EventSubscriber\ResponseSubscriber;
use Drupal\application_passwords\ExpiryDate;
use Drupal\application_passwords\IpRange;
use Drupal\application_passwords\NewApplicationPassword;
use Drupal\application_passwords\RoutePolicy;
use Drupal\Component\Datetime\TimeInterface;
use Drupal\Component\Utility\Html;
use Drupal\Core\DependencyInjection\AutowireTrait;
use Drupal\Core\Extension\ModuleExtensionList;
use Drupal\Core\Form\FormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\user\UserInterface;

/**
 * Creates an application password and shows it once.
 *
 * The new password is shown by rebuilding the form in the same POST
 * response, never by a redirect: it is never written to the session,
 * messenger, form cache or any other storage. Form caching is disabled for
 * this form because core caches every form it rebuilds after a POST, which
 * would otherwise persist the plain text in key_value_expirable for hours.
 * The NewApplicationPassword object refuses serialization as a backstop.
 */
final class ApplicationPasswordAddForm extends FormBase {

  use AutowireTrait;

  /**
   * Preset lifetimes offered, in days.
   */
  protected const PRESET_DAYS = [7, 30, 60, 90, 365];

  /**
   * Constructs the form.
   *
   * Services are protected and not readonly so the form survives
   * serialization should a later change make it cacheable.
   */
  public function __construct(
    protected ApplicationPasswordManagerInterface $manager,
    protected RoutePolicy $routePolicy,
    protected TimeInterface $time,
    protected ModuleExtensionList $moduleExtensionList,
    protected ApplicationPasswordDisplay $display,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'application_passwords_add_form';
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   * @param \Drupal\user\UserInterface|null $user
   *   The account the password is for.
   *
   * @return array<string, mixed>
   *   The form.
   */
  public function buildForm(array $form, FormStateInterface $form_state, ?UserInterface $user = NULL): array {
    $form_state->disableCache();
    assert($user instanceof UserInterface);
    $form_state->set('owner', $user);

    $revealed = $form_state->get('revealed');
    if ($revealed instanceof NewApplicationPassword) {
      return $this->buildReveal($form, $user, $revealed);
    }

    $config = $this->config('application_passwords.settings');
    $form['#attached']['library'][] = 'application_passwords/admin';
    $form['#attributes']['class'][] = 'application-passwords-add-form';

    $creator = $this->currentUser();
    $for_other = (int) $creator->id() !== (int) $user->id();
    if ($for_other) {
      $args = ['%name' => $user->getDisplayName()];
      $message = $config->get('notify_owner') && $user->getEmail()
        ? $this->t("This password will act as %name, so it can also read and edit that account's own content, settings and profile, email address included (but never change its password or email address). It gets only the permissions and roles you both have, and loses any you lose later. %name is told by email, and the password is revoked if your account is blocked or deleted.", $args)
        : $this->t("This password will act as %name, so it can also read and edit that account's own content, settings and profile, email address included (but never change its password or email address). It gets only the permissions and roles you both have, and loses any you lose later. It is revoked if your account is blocked or deleted.", $args);
      $form['for_other'] = [
        '#theme' => 'status_messages',
        '#message_list' => ['warning' => [$message]],
        '#status_headings' => ['warning' => $this->t('Warning message')],
      ];
    }

    if (!$user->hasPermission('use application passwords')) {
      $form['permission_warning'] = [
        '#theme' => 'status_messages',
        '#message_list' => ['warning' => [$this->t('%name does not have the "Use application passwords" permission, so this application password will not work until a role grants it.', ['%name' => $user->getDisplayName()])]],
        '#status_headings' => ['warning' => $this->t('Warning message')],
      ];
    }

    $max = (int) $config->get('max_per_user');
    $at_limit = $this->manager->countActiveForUser((int) $user->id()) >= $max;
    if ($at_limit) {
      $form['limit_warning'] = [
        '#theme' => 'status_messages',
        '#message_list' => ['warning' => [$this->formatPlural($max, 'This account already has the maximum of 1 application password. Revoke it to create another.', 'This account already has the maximum of @count application passwords. Revoke one to create another.')]],
        '#status_headings' => ['warning' => $this->t('Warning message')],
      ];
    }

    $form['label'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Name'),
      '#description' => $this->t('Which application, script or device will use it, for example "Deploy pipeline" or "Laptop MCP client". Names must be unique for this account.'),
      '#required' => TRUE,
      '#maxlength' => 128,
      '#size' => 40,
    ];

    $form['expiration'] = [
      '#type' => 'select',
      '#title' => $this->t('Expires'),
      '#options' => $this->getExpirationOptions(),
      '#default_value' => $this->getDefaultExpiration(),
      '#description' => (int) $config->get('max_lifetime') > 0
        ? $this->formatPlural((int) ceil($config->get('max_lifetime') / 86400), 'On this site application passwords must expire within 1 day.', 'On this site application passwords must expire within @count days.')
        : $this->t('Passwords that expire limit the damage if one leaks. Clients are told the expiry in an Application-Password-Expires response header.'),
    ];
    $form['expiration_date'] = [
      '#type' => 'date',
      '#title' => $this->t('Expiry date'),
      '#description' => $this->t('The password stops working at the end of this day, in your time zone.'),
      '#states' => [
        'visible' => [':input[name="expiration"]' => ['value' => 'custom']],
        'required' => [':input[name="expiration"]' => ['value' => 'custom']],
      ],
    ];

    $groups = $this->routePolicy->getRouteGroups();
    if ($groups) {
      $form['route_groups'] = [
        '#type' => 'checkboxes',
        '#title' => $this->t('Limit to these APIs'),
        '#options' => array_map(static fn (array $group): string => Html::escape((string) $group['label']), $groups),
        '#description' => $this->t('Leave all unchecked to allow every API that accepts application passwords on this site.'),
      ];
    }

    $grantable_roles = $this->manager->getGrantableRoles($user, $creator);
    if ($grantable_roles) {
      $form['roles'] = [
        '#type' => 'checkboxes',
        '#title' => $this->t('Act only with these roles'),
        '#options' => array_map(static fn (string $label): string => Html::escape($label), $grantable_roles),
        '#description' => $for_other
          ? $this->t('Leave all unchecked to act with no roles but "authenticated". Checks that look at roles, such as a view limited to a role, then refuse the password. Only roles you both have are offered.')
          : $this->t('Leave all unchecked to act with all of the account’s roles, unless permissions are limited below: a password limited to permissions acts with no roles but "authenticated", so checks that look at roles, such as a view limited to a role, refuse it.'),
      ];
    }

    $grantable = $this->manager->getGrantablePermissions($user, $creator);
    $form['permission_scope'] = [
      '#type' => 'radios',
      '#title' => $this->t('Permissions'),
      '#options' => [
        'all' => $for_other
          ? $this->formatPlural(count($grantable), 'The 1 permission you both have now', 'All @count permissions you both have now')
          : $this->formatPlural(count($grantable), 'All of the account’s permissions (1 permission now)', 'All of the account’s permissions (@count permissions now)'),
        'limited' => $this->t('Only the permissions I choose'),
      ],
      '#default_value' => 'all',
      '#description' => $for_other
        ? $this->t('The list is fixed when the password is created: it never gains permissions later, and loses any the account loses.')
        : $this->t('The password never has more permissions than the account, and loses any the account loses.'),
    ];
    $form['permissions'] = [
      '#type' => 'container',
      '#tree' => TRUE,
      '#states' => [
        'visible' => [':input[name="permission_scope"]' => ['value' => 'limited']],
      ],
    ];
    // Short lists are shown open; long ones are grouped and collapsed.
    $open = count($grantable) <= 15;
    foreach ($this->groupPermissionsByProvider($grantable) as $provider => $options) {
      $form['permissions'][$provider] = [
        '#type' => 'details',
        '#title' => $this->getProviderName($provider),
        '#open' => $open,
        'list' => [
          '#type' => 'checkboxes',
          '#title' => $this->t('@module permissions', ['@module' => $this->getProviderName($provider)]),
          '#title_display' => 'invisible',
          '#options' => $options,
        ],
      ];
    }

    $form['allowed_ips'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Only allow these IP addresses'),
      '#rows' => 3,
      '#description' => $this->t('One IP address or CIDR range per line, such as 203.0.113.7 or 2001:db8::/32. Leave empty to allow any address. Behind a proxy or CDN this needs the site’s reverse proxy settings.'),
    ];

    $form['actions'] = ['#type' => 'actions'];
    $form['actions']['submit'] = [
      '#type' => 'submit',
      '#value' => $this->t('Create application password'),
      '#button_type' => 'primary',
      '#disabled' => $at_limit,
    ];
    $form['actions']['cancel'] = [
      '#type' => 'link',
      '#title' => $this->t('Cancel'),
      '#url' => ApplicationPasswordDisplay::userPageUrl((int) $user->id()),
      '#attributes' => ['class' => ['button']],
    ];
    return $form;
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function validateForm(array &$form, FormStateInterface $form_state): void {
    $owner = $form_state->get('owner');
    assert($owner instanceof UserInterface);

    $expires = NULL;
    $expiration = (string) $form_state->getValue('expiration');
    if ($expiration === 'custom') {
      $date = trim((string) $form_state->getValue('expiration_date'));
      if ($date === '') {
        $form_state->setErrorByName('expiration_date', $this->t('Choose an expiry date.'));
        return;
      }
      // Core's date element does no server-side validation, and a browser
      // without a date picker sends whatever was typed.
      $expires = ExpiryDate::endOfDay($date, $this->currentUser()->getTimeZone() ?: date_default_timezone_get());
      if ($expires === NULL) {
        $form_state->setErrorByName('expiration_date', $this->t('%date is not a valid date. Use the form YYYY-MM-DD, for example 2027-01-31.', ['%date' => $date]));
        return;
      }
    }
    elseif (!array_key_exists($expiration, $this->getExpirationOptions())) {
      $form_state->setErrorByName('expiration', $this->t('Choose when the password expires.'));
      return;
    }
    elseif ($expiration !== 'never') {
      $expires = $this->time->getCurrentTime() + ((int) $expiration) * 86400;
    }

    $options = [
      'expires' => $expires,
      'route_groups' => array_values(array_filter((array) $form_state->getValue('route_groups', []))),
      'roles' => array_values(array_filter((array) $form_state->getValue('roles', []))),
      'permissions' => [],
      'allowed_ips' => IpRange::split((string) $form_state->getValue('allowed_ips')),
    ];
    if ($form_state->getValue('permission_scope') === 'limited') {
      foreach ((array) $form_state->getValue('permissions', []) as $provider_values) {
        $options['permissions'] = array_merge($options['permissions'], array_values(array_filter((array) ($provider_values['list'] ?? []))));
      }
      if ($options['permissions'] === []) {
        $form_state->setErrorByName('permission_scope', $this->t('Choose at least one permission, or allow all of the account’s permissions.'));
      }
    }

    $element_for = [
      '' => 'label',
      'label' => 'label',
      'expires' => $expiration === 'custom' ? 'expiration_date' : 'expiration',
      'route_groups' => 'route_groups',
      'roles' => 'roles',
      'permissions' => 'permission_scope',
      'allowed_ips' => 'allowed_ips',
    ];
    foreach ($this->manager->validate($owner, (string) $form_state->getValue('label'), $options, $this->currentUser()) as $key => $message) {
      $form_state->setErrorByName($element_for[$key] ?? 'label', $message);
    }
    $form_state->set('options', $options);
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function submitForm(array &$form, FormStateInterface $form_state): void {
    $owner = $form_state->get('owner');
    assert($owner instanceof UserInterface);
    $form_state->set('revealed', $this->manager->create($owner, (string) $form_state->getValue('label'), $form_state->get('options'), $this->currentUser()));
    $form_state->setRebuild();
  }

  /**
   * Builds the one-time display of the new password.
   *
   * It is not rendered as a form: without a <form> element, pressing Enter
   * in the read-only field cannot resubmit and create a second password.
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\user\UserInterface $user
   *   The owner.
   * @param \Drupal\application_passwords\NewApplicationPassword $revealed
   *   The new password.
   *
   * @return array<string, mixed>
   *   The render array.
   */
  protected function buildReveal(array $form, UserInterface $user, NewApplicationPassword $revealed): array {
    $this->getRequest()->attributes->set(ResponseSubscriber::NO_STORE_ATTRIBUTE, TRUE);
    $entity = $revealed->applicationPassword;
    $input_id = Html::getUniqueId('application-password-value');

    $form['#theme_wrappers'] = ['container'];
    $form['#attributes'] = ['class' => ['application-passwords-reveal']];
    $form['#title'] = $this->t('Application password created');
    $form['#after_build'][] = [static::class, 'removeFormInternals'];
    $form['#attached']['library'][] = 'application_passwords/reveal';
    $form['#cache']['max-age'] = 0;

    $form['notice'] = [
      '#theme' => 'status_messages',
      '#message_list' => ['status' => [$this->t('Copy the application password %label now. It is not stored anywhere and will not be shown again.', ['%label' => (string) $entity->label()])]],
      '#status_headings' => ['status' => $this->t('Status message')],
    ];
    $form['value'] = [
      '#type' => 'container',
      '#attributes' => ['class' => ['application-passwords-reveal__value']],
      'label' => [
        '#type' => 'html_tag',
        '#tag' => 'label',
        '#attributes' => ['for' => $input_id, 'class' => ['form-item__label']],
        '#value' => $this->t('New application password'),
      ],
      'input' => [
        '#type' => 'html_tag',
        '#tag' => 'input',
        '#attributes' => [
          'type' => 'text',
          'id' => $input_id,
          'value' => $revealed->getPassword(),
          'readonly' => 'readonly',
          'autocomplete' => 'off',
          'spellcheck' => 'false',
          'size' => 60,
          'class' => ['form-text', 'form-element', 'application-passwords-reveal__input'],
          'data-application-passwords-value' => '',
        ],
      ],
      'copy' => [
        '#type' => 'html_tag',
        '#tag' => 'button',
        '#value' => $this->t('Copy'),
        '#attributes' => [
          'type' => 'button',
          'hidden' => 'hidden',
          'class' => ['button', 'button--small', 'application-passwords-reveal__copy'],
          'aria-controls' => $input_id,
          'data-application-passwords-copy' => '',
        ],
      ],
      'status' => [
        '#type' => 'html_tag',
        '#tag' => 'span',
        '#value' => '',
        '#attributes' => [
          'class' => ['application-passwords-reveal__status'],
          'data-application-passwords-status' => '',
          // Drupal.announce() speaks the result; this text is for sight.
          'aria-hidden' => 'true',
        ],
      ],
    ];
    // A bearer token is only worth naming while the site accepts them.
    $args = [
      '%name' => $user->getAccountName(),
      '%identifier' => $entity->getDisplayIdentifier(),
    ];
    $form['user_name'] = [
      '#type' => 'html_tag',
      '#tag' => 'p',
      '#value' => $this->config('application_passwords.settings')->get('accept_bearer')
        ? $this->t('Use it with the user name %name, or on its own as a bearer token. Its identifier, shown in lists and logs, is %identifier.', $args)
        : $this->t('Use it with the user name %name. Its identifier, shown in lists and logs, is %identifier.', $args),
    ];
    $form['done'] = [
      '#type' => 'link',
      '#title' => $this->t('Done'),
      '#url' => ApplicationPasswordDisplay::userPageUrl((int) $user->id()),
      '#attributes' => ['class' => ['button', 'button--primary']],
    ];
    return $form;
  }

  /**
   * Hides the form ID and tokens on the reveal page, which is not a form.
   *
   * @param array<string, mixed> $form
   *   The built form.
   *
   * @return array<string, mixed>
   *   The form without its internal elements.
   */
  public static function removeFormInternals(array $form): array {
    foreach (['form_build_id', 'form_token', 'form_id'] as $key) {
      if (isset($form[$key])) {
        $form[$key]['#access'] = FALSE;
      }
    }
    return $form;
  }

  /**
   * Returns the expiry choices the site's maximum lifetime allows.
   *
   * @return array<int|string, \Drupal\Core\StringTranslation\TranslatableMarkup>
   *   Options keyed by number of days, 'custom' or 'never'.
   */
  protected function getExpirationOptions(): array {
    $max_days = (int) $this->config('application_passwords.settings')->get('max_lifetime') / 86400;
    $options = [];
    foreach (static::PRESET_DAYS as $days) {
      if ($max_days <= 0 || $days <= $max_days) {
        $options[(string) $days] = $days === 365 ? $this->t('1 year') : $this->formatPlural($days, '1 day', '@count days');
      }
    }
    $options['custom'] = $this->t('On a date I choose');
    if ($max_days <= 0) {
      $options['never'] = $this->t('Never');
    }
    return $options;
  }

  /**
   * Returns the preset closest to the configured default lifetime.
   */
  protected function getDefaultExpiration(): string {
    $options = $this->getExpirationOptions();
    $default_days = (int) round((int) $this->config('application_passwords.settings')->get('default_lifetime') / 86400);
    if ($default_days <= 0) {
      return isset($options['never']) ? 'never' : (string) array_key_first($options);
    }
    $best = NULL;
    foreach (array_keys($options) as $key) {
      if (ctype_digit((string) $key) && ($best === NULL || abs((int) $key - $default_days) < abs((int) $best - $default_days))) {
        $best = (string) $key;
      }
    }
    return $best ?? 'custom';
  }

  /**
   * Groups permission options by the module that provides them.
   *
   * @param array<string, array<string, mixed>> $permissions
   *   Permission definitions keyed by machine name.
   *
   * @return array<string, array<string, string>>
   *   Option labels keyed by provider, then by permission.
   */
  protected function groupPermissionsByProvider(array $permissions): array {
    $grouped = [];
    foreach ($permissions as $name => $definition) {
      $label = Html::escape(strip_tags((string) $definition['title']));
      if (!empty($definition['restrict access'])) {
        $label .= ' <em>' . $this->t('(restricted: grant with care)') . '</em>';
      }
      $grouped[(string) ($definition['provider'] ?? 'other')][(string) $name] = $label;
    }
    uksort($grouped, fn (string $a, string $b): int => strnatcasecmp($this->getProviderName($a), $this->getProviderName($b)));
    return $grouped;
  }

  /**
   * Returns a module's human name, or its machine name.
   */
  protected function getProviderName(string $provider): string {
    return $this->moduleExtensionList->exists($provider) ? $this->moduleExtensionList->getName($provider) : $provider;
  }

}
