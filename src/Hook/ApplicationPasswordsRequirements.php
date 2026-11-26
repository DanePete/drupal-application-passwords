<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Hook;

use Drupal\application_passwords\RoutePolicy;
use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Extension\Requirement\RequirementSeverity;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Routing\RouteProviderInterface;
use Drupal\Core\Site\Settings;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Status report entries for application passwords.
 */
final class ApplicationPasswordsRequirements {

  use StringTranslationTrait;

  /**
   * Constructs the requirements hooks.
   */
  public function __construct(
    protected ConfigFactoryInterface $configFactory,
    protected RouteProviderInterface $routeProvider,
    protected RoutePolicy $routePolicy,
    protected EntityTypeManagerInterface $entityTypeManager,
    protected TimeInterface $time,
    protected RequestStack $requestStack,
  ) {}

  /**
   * Implements hook_runtime_requirements().
   *
   * Reports the two misconfigurations that silently make the module unsafe
   * or useless: accepting passwords over plain HTTP, and no route accepting
   * them at all.
   *
   * @return array<string, array<string, mixed>>
   *   Requirements keyed by ID.
   */
  #[Hook('runtime_requirements')]
  public function runtimeRequirements(): array {
    $config = $this->configFactory->get('application_passwords.settings');
    $settings_url = Url::fromRoute('application_passwords.settings')->toString();
    $requirements = [];

    $requirements['application_passwords_transport'] = $config->get('allow_insecure')
      ? [
        'title' => $this->t('Application passwords over HTTP'),
        'value' => $this->t('Accepted over plain HTTP'),
        'description' => $this->t('Application passwords cross the network readable by anyone in between. Turn this off on <a href=":url">the settings page</a> unless this is a local development site.', [':url' => $settings_url]),
        'severity' => RequirementSeverity::Warning,
      ]
      : [
        'title' => $this->t('Application passwords over HTTP'),
        'value' => $this->t('Refused; HTTPS only'),
        'severity' => RequirementSeverity::OK,
      ];

    // HTTPS detection, IP limits and flood control all depend on the client
    // address Drupal sees. Behind a proxy that is the proxy's, unless the
    // reverse proxy settings say otherwise.
    $request = $this->requestStack->getCurrentRequest();
    $forwarded = $request !== NULL && ($request->headers->has('X-Forwarded-For') || $request->headers->has('X-Forwarded-Proto'));
    $trusted = (bool) Settings::get('reverse_proxy', FALSE);
    $settings_names = [
      '@proxy' => "\$settings['reverse_proxy']",
      '@addresses' => "\$settings['reverse_proxy_addresses']",
    ];
    $requirements['application_passwords_client_address'] = [
      'title' => $this->t('Application passwords: client address'),
      'value' => $this->t('This request comes from @ip over @scheme', [
        '@ip' => $request?->getClientIp() ?? '?',
        '@scheme' => $request?->isSecure() ? 'HTTPS' : 'HTTP',
      ]),
      'description' => $forwarded && !$trusted
        ? $this->t("This request passed through a proxy or CDN (it carries X-Forwarded-* headers), but the reverse proxy settings are off. Every client then appears to come from the proxy: one client's failed attempts can lock others out, IP limits cannot work, and HTTPS may not be recognized. Set <code>@proxy</code> and <code>@addresses</code> in settings.php.", $settings_names)
        : $this->t("Flood control and IP limits use this address. Behind a proxy or CDN, set <code>@proxy</code> and <code>@addresses</code> in settings.php so it is the client's.", $settings_names),
      'severity' => $forwarded && !$trusted ? RequirementSeverity::Warning : RequirementSeverity::Info,
    ];

    // Count API routes that accept passwords, by route group. The
    // introspection route always accepts them and is not counted.
    $accepted = [];
    foreach ($this->routeProvider->getAllRoutes() as $name => $route) {
      $name = (string) $name;
      if ($name !== RoutePolicy::INTROSPECT_ROUTE && $this->routePolicy->acceptsRoute($name, $route)) {
        $group = $this->routePolicy->getGroupsForRoute($name)[0] ?? '';
        $accepted[$group] = ($accepted[$group] ?? 0) + 1;
      }
    }
    $total = array_sum($accepted);
    $groups = $this->routePolicy->getRouteGroups();
    $labels = [];
    foreach ($accepted as $id => $count) {
      $labels[] = $this->t('@group: @count', [
        '@group' => $id === '' ? $this->t('other routes') : ($groups[$id]['label'] ?? $id),
        '@count' => $count,
      ]);
    }
    $requirements['application_passwords_routes'] = $total > 0
      ? [
        'title' => $this->t('Application passwords'),
        'value' => $this->formatPlural($total, 'Accepted on 1 route', 'Accepted on @count routes'),
        'description' => implode('; ', array_map('strval', $labels)),
        'severity' => RequirementSeverity::OK,
      ]
      : [
        'title' => $this->t('Application passwords'),
        'value' => $this->t('Not accepted on any API route'),
        'description' => $this->t('Enable an API module (JSON:API, REST with the "application_passwords" or "basic_auth" authentication, GraphQL or MCP Server), or add a route group on <a href=":url">the settings page</a>.', [':url' => $settings_url]),
        'severity' => RequirementSeverity::Warning,
      ];

    $storage = $this->entityTypeManager->getStorage('application_password');
    $now = $this->time->getCurrentTime();
    $query = $storage->getQuery()->accessCheck(FALSE);
    $not_expired = $query->orConditionGroup()
      ->notExists('expires')
      ->condition('expires', $now, '>');
    $active = (int) $query->condition($not_expired)->count()->execute();
    $never_used = (int) $storage->getQuery()->accessCheck(FALSE)
      ->notExists('last_used')
      ->count()->execute();
    $requirements['application_passwords_count'] = [
      'title' => $this->t('Application passwords in use'),
      'value' => $this->formatPlural($active, '1 active password', '@count active passwords'),
      'description' => $this->formatPlural($never_used, '1 has never been used.', '@count have never been used.'),
      'severity' => RequirementSeverity::Info,
    ];

    return $requirements;
  }

}
