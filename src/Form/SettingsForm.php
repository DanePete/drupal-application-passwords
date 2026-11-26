<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Form;

use Drupal\application_passwords\RoutePolicy;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Config\TypedConfigManagerInterface;
use Drupal\Core\Form\ConfigFormBase;
use Drupal\Core\Form\ConfigTarget;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Routing\RouteProviderInterface;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Configures where application passwords work and their limits.
 *
 * Durations are stored in seconds and shown in days or minutes, converted by
 * the config targets. Route groups are a table with one empty row for adding
 * a group, so the form works without JavaScript or AJAX.
 */
final class SettingsForm extends ConfigFormBase {

  /**
   * Constructs the form.
   */
  public function __construct(
    ConfigFactoryInterface $config_factory,
    TypedConfigManagerInterface $typed_config_manager,
    protected RouteProviderInterface $routeProvider,
    protected RoutePolicy $routePolicy,
  ) {
    parent::__construct($config_factory, $typed_config_manager);
  }

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    return new static(
      $container->get('config.factory'),
      $container->get('config.typed'),
      $container->get('router.route_provider'),
      $container->get(RoutePolicy::class),
    );
  }

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'application_passwords_settings_form';
  }

  /**
   * {@inheritdoc}
   *
   * @return string[]
   *   The editable config names.
   */
  protected function getEditableConfigNames(): array {
    return ['application_passwords.settings'];
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   *
   * @return array<string, mixed>
   *   The form.
   */
  public function buildForm(array $form, FormStateInterface $form_state): array {
    $config_name = 'application_passwords.settings';
    $days = static fn (string $key): ConfigTarget => new ConfigTarget($config_name, $key,
      fromConfig: static fn (int $seconds): int => intdiv($seconds, 86400),
      toConfig: static fn (int|string $value): int => (int) $value * 86400);

    $form['#attached']['library'][] = 'application_passwords/admin';

    $form['acceptance'] = [
      '#type' => 'details',
      '#title' => $this->t('Where application passwords are accepted'),
      '#open' => TRUE,
    ];
    $form['acceptance']['accept_basic_auth_routes'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Accept them on every route that accepts HTTP Basic authentication'),
      '#description' => $this->t('For example REST resources set to "basic_auth". Safe: an application password can do less than the account password HTTP Basic would take. JSON:API and GraphQL accept every authentication method and need nothing here.'),
      '#config_target' => "$config_name:accept_basic_auth_routes",
    ];
    $form['acceptance']['accept_bearer'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Also accept them as bearer tokens'),
      '#description' => $this->t('<code>Authorization: Bearer dap_…</code>, as many MCP clients send credentials. Other bearer tokens, such as OAuth tokens, are left to their own modules.'),
      '#config_target' => "$config_name:accept_bearer",
    ];
    $form['acceptance']['require_route_group'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Accept them only on routes in a route group'),
      '#description' => $this->t("Otherwise any route that lists application passwords (or HTTP Basic, above) also accepts them, for example a custom module's API."),
      '#config_target' => "$config_name:require_route_group",
    ];
    $form['acceptance']['allow_insecure'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Accept them over plain HTTP'),
      '#description' => $this->t('Only for local development. Over HTTP the password crosses the network readable by anyone in between. Behind a TLS-terminating proxy, configure the reverse proxy settings instead.'),
      '#config_target' => "$config_name:allow_insecure",
    ];

    $form['acceptance']['route_groups'] = [
      '#type' => 'table',
      '#caption' => $this->t('Route groups'),
      '#header' => [
        $this->t('ID'),
        $this->t('Label'),
        $this->t('Route name patterns'),
        $this->t('Accept passwords'),
        $this->t('Routes matched now'),
      ],
      '#tree' => TRUE,
      '#attributes' => ['class' => ['application-passwords-route-groups']],
      // Wide on small screens: it scrolls sideways in its own box rather
      // than pushing the page or crushing its fields.
      '#prefix' => '<div class="application-passwords-scroll">',
      '#suffix' => '</div><div class="form-item__description">' . $this->t('Each password can be limited to some of these groups. Patterns are route names, one per line; "*" matches any characters. "Where listed" follows the authentication settings of each route; "Always" suits API modules whose routes do not list application passwords themselves, such as MCP Server; "Never" keeps passwords off the group entirely, for example JSON:API. Fill in the empty last row to add a group; clear a row to remove it.') . '</div>',
    ];
    $counts = $this->countMatchedRoutes();
    $groups = $this->config($config_name)->get('route_groups') ?? [];
    $rows = $groups + ['' => ['label' => '', 'routes' => [], 'accept' => 'listed']];
    $delta = 0;
    foreach ($rows as $id => $group) {
      $position = $delta + 1;
      $form['acceptance']['route_groups'][$delta] = [
        'id' => [
          '#type' => 'textfield',
          '#title' => $this->t('ID of route group @n', ['@n' => $position]),
          '#title_display' => 'invisible',
          '#default_value' => (string) $id,
          '#size' => 12,
          '#maxlength' => 32,
        ],
        'label' => [
          '#type' => 'textfield',
          '#title' => $this->t('Label of route group @n', ['@n' => $position]),
          '#title_display' => 'invisible',
          '#default_value' => $group['label'],
          '#size' => 16,
          '#maxlength' => 64,
        ],
        'routes' => [
          '#type' => 'textarea',
          '#title' => $this->t('Route name patterns of route group @n', ['@n' => $position]),
          '#title_display' => 'invisible',
          '#default_value' => implode("\n", $group['routes']),
          '#rows' => 2,
          '#cols' => 30,
        ],
        'accept' => [
          '#type' => 'select',
          '#title' => $this->t('Where route group @n accepts passwords', ['@n' => $position]),
          '#title_display' => 'invisible',
          '#options' => [
            'listed' => $this->t('Where listed'),
            'always' => $this->t('Always'),
            'never' => $this->t('Never'),
          ],
          '#default_value' => $group['accept'] ?? 'listed',
        ],
        'matched' => [
          '#markup' => $id === '' ? '' : (string) ($counts[$id] ?? 0),
        ],
      ];
      $delta++;
    }

    $form['limits'] = [
      '#type' => 'details',
      '#title' => $this->t('Limits'),
      '#open' => TRUE,
    ];
    $form['limits']['max_per_user'] = [
      '#type' => 'number',
      '#title' => $this->t('Maximum application passwords per account'),
      '#min' => 1,
      '#max' => 1000,
      '#config_target' => "$config_name:max_per_user",
    ];
    $form['limits']['max_lifetime'] = [
      '#type' => 'number',
      '#title' => $this->t('Maximum lifetime'),
      '#field_suffix' => $this->t('days'),
      '#min' => 0,
      '#description' => $this->t('New passwords must expire within this many days. 0 allows passwords that never expire. Existing passwords are not changed.'),
      '#config_target' => $days('max_lifetime'),
    ];
    $form['limits']['default_lifetime'] = [
      '#type' => 'number',
      '#title' => $this->t('Suggested lifetime'),
      '#field_suffix' => $this->t('days'),
      '#min' => 0,
      '#description' => $this->t('Preselected when someone creates a password. 0 preselects "Never" when that is allowed.'),
      '#config_target' => $days('default_lifetime'),
    ];

    $form['security'] = [
      '#type' => 'details',
      '#title' => $this->t('Security'),
      '#open' => TRUE,
    ];
    $form['security']['revoke_on_password_change'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Revoke all of an account’s application passwords when its password changes'),
      '#description' => $this->t('Changing a password is what people do when they think an account is compromised. Logins that only upgrade the stored password hash do not count as a change. Passwords are always revoked when an account is blocked or deleted.'),
      '#config_target' => "$config_name:revoke_on_password_change",
    ];
    $form['security']['notify_owner'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Email the account when someone else creates an application password for it'),
      '#config_target' => "$config_name:notify_owner",
    ];
    $form['security']['flood_limit'] = [
      '#type' => 'number',
      '#title' => $this->t('Wrong secrets allowed from one IP address'),
      '#description' => $this->t('For a real application password sent with the wrong secret. A correct password is never turned away, whatever else comes from the same address.'),
      '#min' => 1,
      '#config_target' => "$config_name:flood.limit",
    ];
    $form['security']['flood_junk_limit'] = [
      '#type' => 'number',
      '#title' => $this->t('Unknown passwords allowed from one IP address'),
      '#description' => $this->t('For passwords that do not exist, such as revoked or made-up ones.'),
      '#min' => 1,
      '#config_target' => "$config_name:flood.junk_limit",
    ];
    $form['security']['flood_window'] = [
      '#type' => 'number',
      '#title' => $this->t('Within'),
      '#field_suffix' => $this->t('minutes'),
      '#min' => 1,
      '#description' => $this->t('After a limit is reached, failing requests from the address get "429 Too Many Requests" until the window passes.'),
      '#config_target' => new ConfigTarget($config_name, 'flood.window',
        fromConfig: static fn (int $seconds): int => intdiv($seconds, 60),
        toConfig: static fn (int|string $value): int => (int) $value * 60),
    ];

    $form['privacy'] = [
      '#type' => 'details',
      '#title' => $this->t('Privacy and retention'),
      '#open' => TRUE,
    ];
    $form['privacy']['ip_retention'] = [
      '#type' => 'number',
      '#title' => $this->t('Keep the last-used IP address for'),
      '#field_suffix' => $this->t('days'),
      '#min' => 0,
      '#description' => $this->t("Shown to the owner to spot use from somewhere unexpected, then erased by cron. 0 never records it. This module's log messages never include addresses, though Drupal's logger records the client address with every log entry."),
      '#config_target' => $days('ip_retention'),
    ];
    $form['privacy']['last_used_interval'] = [
      '#type' => 'number',
      '#title' => $this->t('Record use at most every'),
      '#field_suffix' => $this->t('seconds'),
      '#min' => 0,
      '#max' => 86400,
      '#description' => $this->t('A busy integration would otherwise write to the database on every request.'),
      '#config_target' => "$config_name:last_used_interval",
    ];
    $form['privacy']['expired_retention'] = [
      '#type' => 'number',
      '#title' => $this->t('Delete expired passwords after'),
      '#field_suffix' => $this->t('days'),
      '#min' => 0,
      '#description' => $this->t('Expired passwords stop working at once; keeping them listed for a while tells their owners what to replace.'),
      '#config_target' => $days('expired_retention'),
    ];

    return parent::buildForm($form, $form_state);
  }

  /**
   * {@inheritdoc}
   *
   * @param array<mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function validateForm(array &$form, FormStateInterface $form_state): void {
    parent::validateForm($form, $form_state);

    $max = (int) $form_state->getValue('max_lifetime');
    $default = (int) $form_state->getValue('default_lifetime');
    if ($max > 0 && ($default === 0 || $default > $max)) {
      $form_state->setErrorByName('default_lifetime', $this->t('The suggested lifetime must be between 1 and the maximum lifetime, @max days.', ['@max' => $max]));
    }

    $groups = [];
    foreach ((array) $form_state->getValue('route_groups', []) as $delta => $row) {
      $id = trim((string) ($row['id'] ?? ''));
      $label = trim((string) ($row['label'] ?? ''));
      $patterns = preg_split('/\s+/', (string) ($row['routes'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: [];
      if ($id === '' && $label === '' && $patterns === []) {
        // The empty row for adding a group, or a cleared row.
        continue;
      }
      $element = "route_groups][$delta";
      if (!preg_match('/^[a-z][a-z0-9_]{0,31}$/', $id)) {
        $form_state->setErrorByName("$element][id", $this->t('Route group IDs start with a lowercase letter and use only lowercase letters, numbers and underscores, up to 32 characters.'));
      }
      elseif (isset($groups[$id])) {
        $form_state->setErrorByName("$element][id", $this->t('The route group ID %id is used twice.', ['%id' => $id]));
      }
      if ($label === '') {
        $form_state->setErrorByName("$element][label", $this->t('Give route group %id a label.', ['%id' => $id]));
      }
      if ($patterns === []) {
        $form_state->setErrorByName("$element][routes", $this->t('Give route group %id at least one route name pattern.', ['%id' => $id]));
      }
      foreach ($patterns as $pattern) {
        if (!preg_match('/^[A-Za-z0-9_.*-]+$/', $pattern)) {
          $form_state->setErrorByName("$element][routes", $this->t('%pattern is not a route name pattern: use letters, numbers, ".", "_", "-" and "*".', ['%pattern' => $pattern]));
        }
        elseif (trim($pattern, '*.') === '') {
          $form_state->setErrorByName("$element][routes", $this->t('%pattern would match every route. Name the API routes instead.', ['%pattern' => $pattern]));
        }
      }
      $accept = (string) ($row['accept'] ?? 'listed');
      $groups[$id] = [
        'label' => $label,
        'routes' => array_values(array_unique($patterns)),
        'accept' => in_array($accept, ['always', 'listed', 'never'], TRUE) ? $accept : 'listed',
      ];
    }
    $form_state->set('route_groups', $groups);
  }

  /**
   * {@inheritdoc}
   *
   * @param array<mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function submitForm(array &$form, FormStateInterface $form_state): void {
    parent::submitForm($form, $form_state);
    $this->config('application_passwords.settings')
      ->set('route_groups', $form_state->get('route_groups'))
      ->save();
  }

  /**
   * Counts the routes each configured group matches right now.
   *
   * Walks the whole router once; this is an admin page, so the cost is fine
   * and it shows at once when a pattern has a typo.
   *
   * @return array<string, int>
   *   Counts keyed by route group ID.
   */
  protected function countMatchedRoutes(): array {
    $counts = [];
    foreach ($this->routeProvider->getAllRoutes() as $name => $route) {
      foreach ($this->routePolicy->getGroupsForRoute((string) $name) as $id) {
        $counts[$id] = ($counts[$id] ?? 0) + 1;
      }
    }
    return $counts;
  }

}
