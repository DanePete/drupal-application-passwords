<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Unit;

use Drupal\application_passwords\AuthenticatedApplicationPassword;
use Drupal\application_passwords\RoutePolicy;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Component\Routing\Route;

/**
 * Tests which routes accept application passwords.
 */
#[CoversClass(RoutePolicy::class)]
#[Group('application_passwords')]
final class RoutePolicyTest extends UnitTestCase {

  /**
   * Builds a policy over the given settings.
   *
   * @param array<string, mixed> $settings
   *   Settings to merge over the defaults.
   */
  protected function policy(array $settings = []): RoutePolicy {
    $settings += [
      'accept_basic_auth_routes' => TRUE,
      'require_route_group' => FALSE,
      'route_groups' => [
        'jsonapi' => ['label' => 'JSON:API', 'routes' => ['jsonapi.*'], 'accept' => 'always'],
        'rest' => ['label' => 'REST', 'routes' => ['rest.*', 'view.*.rest_export_*'], 'accept' => 'listed'],
        'mcp' => ['label' => 'MCP', 'routes' => ['mcp_server.handle'], 'accept' => 'always'],
      ],
    ];
    return new RoutePolicy($this->getConfigFactoryStub(['application_passwords.settings' => $settings]));
  }

  /**
   * Builds a route with the given _auth option and other options.
   *
   * @param string[]|null $auth
   *   The _auth option, or NULL for none.
   * @param array<string, mixed> $options
   *   Other route options.
   */
  protected function route(?array $auth, array $options = []): Route {
    if ($auth !== NULL) {
      $options['_auth'] = $auth;
    }
    return new Route('/example', [], [], $options);
  }

  /**
   * Builds an authenticated password snapshot limited to route groups.
   *
   * @param string[] $route_groups
   *   The route groups.
   */
  protected function password(array $route_groups = []): AuthenticatedApplicationPassword {
    return new AuthenticatedApplicationPassword(1, 'uuid', 'Acme sync', 2, 'abcdefghijkl', $route_groups, [], [], ['authenticated'], NULL, 0, NULL, 'basic');
  }

  /**
   * Route name patterns.
   */
  #[DataProvider('providerPatterns')]
  public function testPatternMatches(string $pattern, string $route_name, bool $expected): void {
    $this->assertSame($expected, RoutePolicy::patternMatches($pattern, $route_name));
  }

  /**
   * Pattern cases.
   *
   * @return array<string, array{string, string, bool}>
   *   Test cases.
   */
  public static function providerPatterns(): array {
    return [
      'exact' => ['mcp.post', 'mcp.post', TRUE],
      'exact differs' => ['mcp.post', 'mcp.posts', FALSE],
      'dot is literal' => ['mcp.post', 'mcpXpost', FALSE],
      'wildcard suffix' => ['jsonapi.*', 'jsonapi.node--article.individual', TRUE],
      'wildcard needs the prefix' => ['jsonapi.*', 'xjsonapi.node', FALSE],
      'wildcard middle' => ['graphql.query.*', 'graphql.query.default', TRUE],
      'wildcard does not match the bare prefix' => ['rest.*', 'rest', FALSE],
      'regex characters are literal' => ['a+b', 'aab', FALSE],
    ];
  }

  /**
   * Which routes accept application passwords at all.
   */
  public function testAcceptsRoute(): void {
    $policy = $this->policy();
    $this->assertTrue($policy->acceptsRoute('custom.api', $this->route(['application_passwords'])), 'Listed in _auth.');
    $this->assertTrue($policy->acceptsRoute('custom.api', $this->route(['basic_auth'])), 'Wherever HTTP Basic is accepted.');
    $this->assertFalse($policy->acceptsRoute('custom.api', $this->route(['cookie'])), 'Cookie only.');
    $this->assertFalse($policy->acceptsRoute('custom.page', $this->route(NULL)), 'No _auth: global providers only.');
    $this->assertTrue($policy->acceptsRoute('mcp_server.handle', $this->route(['cookie'])), 'Always-accept group.');
    $this->assertTrue($policy->acceptsRoute('jsonapi.node--article.collection', $this->route(NULL)), 'Always-accept wildcard group.');
    $this->assertFalse($policy->acceptsRoute('rest.entity.node.GET', $this->route(['cookie'])), 'REST follows the resource authentication.');
    $this->assertTrue($policy->acceptsRoute('rest.entity.node.GET', $this->route(['cookie', 'basic_auth'])));

    $strict = $this->policy(['accept_basic_auth_routes' => FALSE]);
    $this->assertFalse($strict->acceptsRoute('custom.api', $this->route(['basic_auth'])));

    // Views REST exports are in the REST group and follow their own setting.
    $this->assertSame(['rest'], $policy->getGroupsForRoute('view.content.rest_export_1'));
    $this->assertTrue($policy->acceptsRoute('view.content.rest_export_1', $this->route(['basic_auth'])));
  }

  /**
   * A group set to "never" keeps passwords off routes that list them.
   */
  public function testNeverGroup(): void {
    $groups = [
      'jsonapi' => ['label' => 'JSON:API', 'routes' => ['jsonapi.*'], 'accept' => 'never'],
      'mcp' => ['label' => 'MCP', 'routes' => ['mcp_server.handle', 'jsonapi.special'], 'accept' => 'always'],
    ];
    $policy = $this->policy(['route_groups' => $groups]);
    $all_providers = $this->route(['application_passwords', 'basic_auth', 'cookie']);
    $this->assertFalse($policy->acceptsRoute('jsonapi.node--article.collection', $all_providers));
    $this->assertFalse($policy->acceptsRoute('jsonapi.special', $this->route(['application_passwords'])), '"Never" wins over "always".');
    $this->assertTrue($policy->acceptsRoute('mcp_server.handle', $this->route(['cookie'])));
    $this->assertFalse($policy->allows('jsonapi.node--article.collection', $this->route(['application_passwords']), $this->password()));
  }

  /**
   * The site can accept passwords only on routes in a route group.
   */
  public function testRequireRouteGroup(): void {
    $policy = $this->policy(['require_route_group' => TRUE]);
    $this->assertFalse($policy->acceptsRoute('custom.api', $this->route(['application_passwords'])), 'Ungrouped routes refuse.');
    $this->assertFalse($policy->acceptsRoute('custom.api', $this->route(['basic_auth'])));
    $this->assertTrue($policy->acceptsRoute('rest.entity.node.GET', $this->route(['application_passwords'])));
    $this->assertTrue($policy->acceptsRoute(RoutePolicy::INTROSPECT_ROUTE, $this->route(['application_passwords'])), 'Introspection still works.');
  }

  /**
   * Login, account and admin routes refuse passwords whatever the settings.
   */
  public function testDeniedRoutes(): void {
    $policy = $this->policy([
      'route_groups' => [
        'reckless' => [
          'label' => 'Everything',
          'routes' => ['user.*', 'entity.user.*', 'system.*'],
          'accept' => 'always',
        ],
      ],
    ]);
    $denied = [
      'user.login',
      'user.login.http',
      'user.pass',
      'user.reset.login',
      'user.register',
      'entity.user.edit_form',
      'entity.user.cancel_form',
      'application_passwords.add',
      'entity.application_password.delete_form',
    ];
    foreach ($denied as $name) {
      $this->assertFalse($policy->acceptsRoute($name, $this->route(['application_passwords'])), $name);
    }
    $this->assertFalse($policy->acceptsRoute('system.admin_content', $this->route(['application_passwords'], ['_admin_route' => TRUE])), 'Admin routes.');
    $this->assertTrue($policy->acceptsRoute('entity.user.canonical', $this->route(NULL)), 'A group can still reach a non-denied user route.');
    $this->assertTrue($policy->acceptsRoute(RoutePolicy::INTROSPECT_ROUTE, $this->route(['application_passwords'])));
  }

  /**
   * Only groups with a route that accepts passwords count as accepting.
   */
  public function testAcceptingGroups(): void {
    $routes = [
      'jsonapi.node--article.collection' => $this->route(['application_passwords', 'cookie']),
      'rest.entity.node.GET' => $this->route(['cookie']),
      'custom.api' => $this->route(['application_passwords']),
      RoutePolicy::INTROSPECT_ROUTE => $this->route(['application_passwords']),
    ];
    // REST has a route, but it takes cookies only; MCP has no route at all.
    $this->assertSame(['jsonapi'], $this->policy()->getAcceptingGroups($routes));

    $routes['rest.entity.node.GET'] = $this->route(['basic_auth']);
    $routes['mcp_server.handle'] = $this->route(['cookie']);
    $this->assertSame(['jsonapi', 'rest', 'mcp'], $this->policy()->getAcceptingGroups($routes), 'In configured order.');

    $groups = [
      'jsonapi' => ['label' => 'JSON:API', 'routes' => ['jsonapi.*'], 'accept' => 'never'],
      'mcp' => ['label' => 'MCP', 'routes' => ['mcp_server.handle'], 'accept' => 'always'],
    ];
    $this->assertSame(['mcp'], $this->policy(['route_groups' => $groups])->getAcceptingGroups($routes));
    $this->assertSame([], $this->policy()->getAcceptingGroups([]));
  }

  /**
   * A password limited to route groups only works in those groups.
   */
  public function testAllowsHonorsRouteGroups(): void {
    $policy = $this->policy();
    $jsonapi_only = $this->password(['jsonapi']);
    $this->assertTrue($policy->allows('jsonapi.user--user.individual', $this->route(NULL), $jsonapi_only));
    $this->assertFalse($policy->allows('mcp_server.handle', $this->route(['cookie']), $jsonapi_only));
    $this->assertFalse($policy->allows('custom.api', $this->route(['application_passwords']), $jsonapi_only), 'Ungrouped routes are outside every group.');
    $this->assertTrue($policy->allows(RoutePolicy::INTROSPECT_ROUTE, $this->route(['application_passwords']), $jsonapi_only), 'Introspection is always allowed.');

    $unlimited = $this->password();
    $this->assertTrue($policy->allows('custom.api', $this->route(['application_passwords']), $unlimited));
    $this->assertTrue($policy->allows('mcp_server.handle', $this->route(['cookie']), $unlimited));
    $this->assertFalse($policy->allows('custom.page', $this->route(['cookie']), $unlimited));
    $this->assertSame(['jsonapi'], $policy->getGroupsForRoute('jsonapi.resource_list'));
    $this->assertSame([], $policy->getGroupsForRoute('node.add'));
  }

}
