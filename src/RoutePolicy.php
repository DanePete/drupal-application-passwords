<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\Core\Config\ConfigFactoryInterface;
use Symfony\Component\Routing\Route;

/**
 * Decides on which routes an application password is accepted.
 *
 * Each route group says where in it passwords are accepted:
 * - "never": nowhere in the group, even where a route lists the provider
 *   (for example to keep passwords off JSON:API);
 * - "always": on every route in the group, even where a route does not list
 *   it (for API modules such as mcp_server whose routes list only cookies);
 * - "listed": where the route's _auth option lists "application_passwords",
 *   or "basic_auth" when the site accepts passwords wherever HTTP Basic is
 *   accepted (application passwords are strictly weaker than the account
 *   password basic_auth takes, so this never widens access).
 *
 * "Never" wins over "always" when a route is in several groups. Routes in no
 * group follow the "listed" rule, unless the site accepts passwords only in
 * route groups.
 *
 * Login, logout, password reset, registration, account edit and cancel
 * routes, this module's own management routes and every admin route refuse
 * application passwords regardless of configuration: they must never be a
 * way into the site UI or to the account password. A password limited to
 * route groups is accepted only on routes in one of its groups.
 */
class RoutePolicy {

  /**
   * The introspection route, which every valid password may call.
   */
  public const INTROSPECT_ROUTE = 'application_passwords.introspect';

  /**
   * Routes that never accept application passwords.
   */
  public const DENIED_ROUTES = [
    'user.login',
    'user.login.http',
    'user.login_status.http',
    'user.logout',
    'user.logout.confirm',
    'user.logout.http',
    'user.pass',
    'user.pass.http',
    'user.reset',
    'user.reset.login',
    'user.reset.form',
    'user.register',
    'user.cancel_confirm',
    'user.multiple_cancel_confirm',
    'entity.user.edit_form',
    'entity.user.cancel_form',
    'application_passwords.*',
    'entity.application_password.*',
  ];

  /**
   * Compiled route name patterns, keyed by pattern.
   *
   * @var array<string, string>
   */
  protected static array $compiled = [];

  /**
   * Constructs the route policy.
   */
  public function __construct(
    protected ConfigFactoryInterface $configFactory,
  ) {}

  /**
   * Returns the configured route groups.
   *
   * @return array<string, array{label: string, routes: string[], accept: string}>
   *   Route groups keyed by ID.
   */
  public function getRouteGroups(): array {
    return $this->configFactory->get('application_passwords.settings')->get('route_groups') ?? [];
  }

  /**
   * Returns the IDs of the route groups a route belongs to.
   *
   * @return string[]
   *   Route group IDs.
   */
  public function getGroupsForRoute(string $route_name): array {
    $groups = [];
    foreach ($this->getRouteGroups() as $id => $group) {
      foreach ($group['routes'] as $pattern) {
        if (static::patternMatches($pattern, $route_name)) {
          $groups[] = (string) $id;
          break;
        }
      }
    }
    return $groups;
  }

  /**
   * Returns the route groups in which some route accepts passwords now.
   *
   * A group whose module is not installed matches no route, a group left at
   * "where listed" may match only routes that list other credentials, and a
   * group set to "never" accepts on none: a password works in none of them,
   * so none of them should be named as an API that takes passwords.
   *
   * @param iterable<int|string, \Symfony\Component\Routing\Route> $routes
   *   Routes keyed by name, such as the route provider's getAllRoutes().
   *
   * @return string[]
   *   Route group IDs, in configured order.
   */
  public function getAcceptingGroups(iterable $routes): array {
    $accepting = [];
    foreach ($routes as $name => $route) {
      $name = (string) $name;
      $groups = $name === static::INTROSPECT_ROUTE ? [] : $this->getGroupsForRoute($name);
      if ($groups && $this->acceptsRoute($name, $route)) {
        $accepting += array_fill_keys($groups, TRUE);
      }
    }
    $ids = [];
    foreach (array_keys($this->getRouteGroups()) as $id) {
      if (isset($accepting[$id])) {
        $ids[] = (string) $id;
      }
    }
    return $ids;
  }

  /**
   * Whether a route refuses application passwords whatever the settings.
   */
  public function isDenied(string $route_name, Route $route): bool {
    if ($route_name === static::INTROSPECT_ROUTE) {
      return FALSE;
    }
    if ($route->getOption('_admin_route')) {
      return TRUE;
    }
    foreach (static::DENIED_ROUTES as $pattern) {
      if (static::patternMatches($pattern, $route_name)) {
        return TRUE;
      }
    }
    return FALSE;
  }

  /**
   * Whether a route accepts application passwords at all.
   */
  public function acceptsRoute(string $route_name, Route $route): bool {
    if ($route_name === static::INTROSPECT_ROUTE) {
      return TRUE;
    }
    if ($this->isDenied($route_name, $route)) {
      return FALSE;
    }
    $groups = $this->getRouteGroups();
    $modes = [];
    foreach ($this->getGroupsForRoute($route_name) as $id) {
      $modes[] = $groups[$id]['accept'] ?? 'listed';
    }
    if (in_array('never', $modes, TRUE)) {
      return FALSE;
    }
    if (in_array('always', $modes, TRUE)) {
      return TRUE;
    }
    $config = $this->configFactory->get('application_passwords.settings');
    if ($modes === [] && $config->get('require_route_group')) {
      return FALSE;
    }
    $auth = (array) ($route->getOption('_auth') ?? []);
    return in_array(ApplicationPasswordAuth::PROVIDER_ID, $auth, TRUE)
      || ($config->get('accept_basic_auth_routes') && in_array('basic_auth', $auth, TRUE));
  }

  /**
   * Whether a particular application password may be used on a route.
   */
  public function allows(string $route_name, Route $route, AuthenticatedApplicationPassword $application_password): bool {
    if ($route_name === static::INTROSPECT_ROUTE) {
      return TRUE;
    }
    if (!$this->acceptsRoute($route_name, $route)) {
      return FALSE;
    }
    if (!$application_password->hasRouteGroupScope()) {
      return TRUE;
    }
    return (bool) array_intersect($application_password->routeGroups, $this->getGroupsForRoute($route_name));
  }

  /**
   * Matches a route name against a pattern where "*" is any characters.
   */
  public static function patternMatches(string $pattern, string $route_name): bool {
    if (!str_contains($pattern, '*')) {
      return $pattern === $route_name;
    }
    $regex = static::$compiled[$pattern] ??= '/^' . str_replace('\*', '.*', preg_quote($pattern, '/')) . '$/';
    return preg_match($regex, $route_name) === 1;
  }

}
