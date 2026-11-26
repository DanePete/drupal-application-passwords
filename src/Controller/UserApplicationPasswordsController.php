<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Controller;

use Drupal\application_passwords\ApplicationPasswordDisplay;
use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\RoutePolicy;
use Drupal\Component\Utility\Html;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Controller\ControllerBase;
use Drupal\Core\Url;
use Drupal\user\UserInterface;

/**
 * Lists one account's application passwords.
 */
final class UserApplicationPasswordsController extends ControllerBase {

  /**
   * Constructs the controller.
   */
  public function __construct(
    protected ApplicationPasswordManagerInterface $manager,
    protected ApplicationPasswordDisplay $display,
    protected RoutePolicy $routePolicy,
  ) {}

  /**
   * Builds the list page.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function list(UserInterface $user): array {
    $own = (int) $user->id() === (int) $this->currentUser()->id();
    $passwords = $this->manager->loadForUser((int) $user->id());

    $build['intro'] = [
      '#type' => 'html_tag',
      '#tag' => 'p',
      '#value' => $own
        ? $this->t('Application passwords let apps, scripts and AI agents use this site’s APIs as you, without your account password. Each one can be limited to some APIs and permissions, set to expire, and revoked on its own. They cannot be used to sign in to the site.')
        : $this->t('Application passwords let apps, scripts and AI agents use this site’s APIs as %name. They cannot be used to sign in to the site.', ['%name' => $user->getDisplayName()]),
    ];

    if (!$user->hasPermission('use application passwords')) {
      $build['permission_warning'] = [
        '#theme' => 'status_messages',
        '#message_list' => [
          'warning' => [$this->t('%name does not have the "Use application passwords" permission, so these application passwords do not work until a role grants it.', ['%name' => $user->getDisplayName()])],
        ],
        '#status_headings' => ['warning' => $this->t('Warning message')],
      ];
    }

    $build['table'] = $this->display->buildTable($passwords, FALSE, $own
      ? $this->t('You have no application passwords yet.')
      : $this->t('%name has no application passwords.', ['%name' => $user->getDisplayName()]));

    if ($passwords) {
      $build['revoke_all'] = [
        '#type' => 'link',
        '#title' => $this->formatPlural(count($passwords), 'Revoke the application password', 'Revoke all @count application passwords'),
        '#url' => Url::fromRoute('application_passwords.revoke_all', ['user' => $user->id()]),
        '#attributes' => ['class' => ['button', 'button--danger']],
      ];
    }

    $build['usage'] = $this->buildUsage($user);

    (new CacheableMetadata())
      ->addCacheableDependency($user)
      ->addCacheableDependency($this->config('application_passwords.settings'))
      ->addCacheContexts(['user', 'user.permissions'])
      ->applyTo($build);
    return $build;
  }

  /**
   * Quotes a value for a POSIX shell example.
   *
   * Not escapeshellarg(), which some hardened hosts disable and which drops
   * non-ASCII letters under PHP's default C locale.
   */
  protected static function shellQuote(string $value): string {
    return "'" . str_replace("'", "'\\''", $value) . "'";
  }

  /**
   * Explains how clients send an application password.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  protected function buildUsage(UserInterface $user): array {
    $base_url = Url::fromRoute('<front>')->setAbsolute()->toString();
    $name = $user->getAccountName();
    $groups = array_map(static fn (array $group): string => (string) $group['label'], $this->routePolicy->getRouteGroups());

    $build = [
      '#type' => 'details',
      '#title' => $this->t('How to use an application password'),
      '#open' => FALSE,
    ];
    $build['basic'] = [
      '#type' => 'html_tag',
      '#tag' => 'p',
      '#value' => $this->t('Send it with HTTP Basic authentication, with the account name %name as the user name, for example:', ['%name' => $name]),
    ];
    $build['basic_example'] = [
      '#type' => 'html_tag',
      '#tag' => 'pre',
      '#value' => Html::escape('curl -u ' . static::shellQuote($name . ':APPLICATION_PASSWORD') . ' ' . static::shellQuote(rtrim($base_url, '/') . ($this->moduleHandler()->moduleExists('jsonapi') ? '/jsonapi' : '/'))),
    ];
    if ($this->config('application_passwords.settings')->get('accept_bearer')) {
      $build['bearer'] = [
        '#type' => 'html_tag',
        '#tag' => 'p',
        '#value' => $this->t('Clients that only take a token, such as many MCP clients, can send it as a bearer token instead:'),
      ];
      $build['bearer_example'] = [
        '#type' => 'html_tag',
        '#tag' => 'pre',
        '#value' => 'Authorization: Bearer APPLICATION_PASSWORD',
      ];
    }
    if ($groups) {
      $build['groups'] = [
        '#type' => 'html_tag',
        '#tag' => 'p',
        '#value' => $this->t('This site accepts application passwords for: @groups. A client can check which password it is using at %path.', [
          '@groups' => implode(', ', $groups),
          '%path' => Url::fromRoute(RoutePolicy::INTROSPECT_ROUTE)->toString(),
        ]),
      ];
    }
    return $build;
  }

}
