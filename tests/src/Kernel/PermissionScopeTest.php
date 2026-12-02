<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\Access\ApplicationPasswordAccessPolicy;
use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\application_passwords\Cache\Context\ApplicationPasswordCacheContext;
use Drupal\application_passwords\Cache\Context\ScopedCacheContextBase;
use Drupal\application_passwords\Cache\Context\ScopedIsSuperUserCacheContext;
use Drupal\application_passwords\Cache\Context\ScopedUserCacheContext;
use Drupal\application_passwords\Cache\Context\ScopedUserRolesCacheContext;
use Drupal\application_passwords\EventSubscriber\ContainerRebuildSubscriber;
use Drupal\application_passwords\PageCache\DisallowApplicationPasswordRequests;
use Drupal\application_passwords_test\AcmeGrantAccessPolicy;
use Drupal\application_passwords_test\AcmeScopeAccessPolicy;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Condition\ConditionInterface;
use Drupal\Core\PageCache\RequestPolicyInterface;
use Drupal\Core\Plugin\ContextAwarePluginInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Session\AnonymousUserSession;
use Drupal\Core\Session\UserSession;
use Drupal\user\Entity\Role;
use Drupal\user\Entity\User;
use Drupal\user\Plugin\views\access\Role as ViewsRoleAccess;
use Drupal\user\RoleInterface;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * Tests what a scoped password may do, and that caches keep scopes apart.
 *
 * Each claim the README makes about scopes has a test here: permissions,
 * roles as role checks see them, node grants keyed on roles, other access
 * policy scopes, super users, and cache variation.
 */
#[CoversClass(ApplicationPasswordAccessPolicy::class)]
#[CoversClass(ApplicationPasswordCacheContext::class)]
#[CoversClass(ScopedCacheContextBase::class)]
#[CoversClass(ScopedUserCacheContext::class)]
#[CoversClass(ScopedUserRolesCacheContext::class)]
#[CoversClass(ScopedIsSuperUserCacheContext::class)]
#[CoversClass(DisallowApplicationPasswordRequests::class)]
#[CoversClass(ContainerRebuildSubscriber::class)]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class PermissionScopeTest extends ApplicationPasswordsKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'views', 'application_passwords', 'application_passwords_test'];

  /**
   * The password owner: roles editor and reviewer.
   */
  protected UserInterface $owner;

  /**
   * Another account with exactly the owner's roles.
   */
  protected UserInterface $twin;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    Role::create(['id' => 'editor', 'label' => 'Editor'])
      ->grantPermission('access content')
      ->grantPermission('access site reports')
      ->save();
    Role::create(['id' => 'reviewer', 'label' => 'Reviewer'])
      ->grantPermission('view the administration theme')
      ->save();
    $this->owner = $this->createOwner([], 'acme-editor');
    $this->twin = $this->createOwner([], 'northwind-editor');
    foreach ([$this->owner, $this->twin] as $account) {
      $account->addRole('editor');
      $account->addRole('reviewer');
      $account->save();
    }
  }

  /**
   * A permission list limits permissions, and role checks fail closed.
   */
  public function testPermissionScope(): void {
    $this->assertTrue($this->owner->hasPermission('access site reports'));

    $token = $this->createPassword($this->owner, ['permissions' => ['access content']])->getPassword();
    $account = $this->authenticate($this->apiRequest($token, 'acme-editor'));
    $this->assertInstanceOf(UserSession::class, $account);
    $this->assertSame((int) $this->owner->id(), (int) $account->id());
    $this->assertSame('acme-editor', $account->getAccountName());

    $this->assertTrue($account->hasPermission('access content'));
    $this->assertFalse($account->hasPermission('access site reports'));
    $this->assertFalse($account->hasPermission('use application passwords'), 'Not in the list.');
    $this->assertSame([AccountInterface::AUTHENTICATED_ROLE], $account->getRoles());
    $this->assertFalse($account->hasRole('editor'));
    $this->assertFalse($this->container->get('current_user')->hasPermission('access site reports'));

    // The owner's user entity, checked in the same request, is limited too.
    $this->assertFalse($this->owner->hasPermission('access site reports'));
    // Another account with the same roles is not limited, and calculating it
    // first does not poison the owner's result.
    $this->assertTrue($this->twin->hasPermission('access site reports'));
    $this->assertFalse($account->hasPermission('access site reports'));

    // A request with the account's session, after the limited one.
    $this->makeMainRequest(Request::create('https://example.test/'));
    $this->assertTrue($this->owner->hasPermission('access site reports'));
  }

  /**
   * A role scope limits both the roles role checks see and the permissions.
   */
  public function testRoleScope(): void {
    $token = $this->createPassword($this->owner, ['roles' => ['editor']])->getPassword();
    $account = $this->authenticate($this->apiRequest($token, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertEqualsCanonicalizing([AccountInterface::AUTHENTICATED_ROLE, 'editor'], $account->getRoles());
    $this->assertTrue($account->hasPermission('access site reports'), 'From the editor role.');
    $this->assertFalse($account->hasPermission('view the administration theme'), 'The reviewer role is out of scope.');
    $this->assertFalse($account->hasPermission('use application passwords'), 'That permission comes from a role out of scope.');
    $this->assertFalse($this->owner->hasPermission('view the administration theme'), 'The owner entity too.');
  }

  /**
   * Role and permission scopes combine as an intersection.
   */
  public function testRoleAndPermissionScope(): void {
    $token = $this->createPassword($this->owner, [
      'roles' => ['editor'],
      'permissions' => ['access site reports', 'view the administration theme'],
    ])->getPassword();
    $account = $this->authenticate($this->apiRequest($token, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertTrue($account->hasPermission('access site reports'));
    $this->assertFalse($account->hasPermission('view the administration theme'), 'Listed, but its role is out of scope.');
    $this->assertFalse($account->hasPermission('access content'), 'Its role is in scope, but it is not listed.');
  }

  /**
   * Role-based checks: Views role access and node grants keyed on roles.
   */
  public function testRoleChecksSeeNarrowedRoles(): void {
    $views_role = $this->container->get('plugin.manager.views.access')->createInstance('role');
    assert($views_role instanceof ViewsRoleAccess);
    $views_role->options['role'] = ['editor' => 'editor'];
    $module_handler = $this->container->get('module_handler');
    $grants = static fn (AccountInterface $account): array => $module_handler->invokeAll('node_grants', [
      $account,
      'view',
    ]);

    $this->assertTrue($views_role->access($this->owner));
    $this->assertContains(crc32('editor'), $grants($this->owner)['acme_role']);
    $tokens = [
      'limited' => $this->createPassword($this->owner, ['permissions' => ['access content']], 'Limited')->getPassword(),
      'editor' => $this->createPassword($this->owner, ['roles' => ['editor']], 'Editor')->getPassword(),
      'reviewer' => $this->createPassword($this->owner, ['roles' => ['reviewer']], 'Reviewer')->getPassword(),
      'full' => $this->createPassword($this->owner, [], 'Full')->getPassword(),
    ];

    $limited = $this->authenticate($this->apiRequest($tokens['limited'], 'acme-editor'));
    $this->assertNotNull($limited);
    $this->assertFalse($views_role->access($limited), 'A permission-limited password fails role checks.');
    $this->assertSame([crc32(AccountInterface::AUTHENTICATED_ROLE)], $grants($limited)['acme_role']);
    // Block visibility by role is not such a check, as the README says under
    // "What it does not reach": core hands its "User Role" condition the
    // user entity loaded from storage, which has all of the owner's roles.
    $user_role = $this->container->get('plugin.manager.condition')->createInstance('user_role', ['roles' => ['editor' => 'editor']]);
    $this->assertInstanceOf(ConditionInterface::class, $user_role);
    $this->assertInstanceOf(ContextAwarePluginInterface::class, $user_role);
    $user_role->setContext('user', $this->container->get('user.current_user_context')->getRuntimeContexts(['current_user'])['current_user']);
    $this->assertTrue($user_role->evaluate(), 'The "User Role" condition reads the user entity, not the request.');

    $editor = $this->authenticate($this->apiRequest($tokens['editor'], 'acme-editor'));
    $this->assertNotNull($editor);
    $this->assertTrue($views_role->access($editor));
    $this->assertNotContains(crc32('reviewer'), $grants($editor)['acme_role']);

    $reviewer = $this->authenticate($this->apiRequest($tokens['reviewer'], 'acme-editor'));
    $this->assertNotNull($reviewer);
    $this->assertFalse($views_role->access($reviewer));

    // Not limited: everything the owner has.
    $full = $this->authenticate($this->apiRequest($tokens['full'], 'acme-editor'));
    $this->assertNotNull($full);
    $this->assertTrue($views_role->access($full));
    $this->assertSame('0', $this->container->get('cache_context.user.application_password')->getContext());
  }

  /**
   * Other access policy scopes fail closed under a permission list.
   */
  public function testOtherScopes(): void {
    $processor = $this->container->get('access_policy_processor');
    $acme = static fn (AccountInterface $account): bool => (bool) $processor->processAccessPolicies($account, AcmeScopeAccessPolicy::SCOPE)
      ->getItem(AcmeScopeAccessPolicy::SCOPE, AcmeScopeAccessPolicy::SCOPE);
    $this->assertTrue($acme($this->owner));
    $limited_token = $this->createPassword($this->owner, ['permissions' => ['access content']], 'Limited')->getPassword();
    $role_token = $this->createPassword($this->owner, ['roles' => ['editor']], 'Editor')->getPassword();

    $limited = $this->authenticate($this->apiRequest($limited_token, 'acme-editor'));
    $this->assertNotNull($limited);
    $this->assertFalse($acme($limited), 'A permission list names Drupal permissions only.');

    $role_only = $this->authenticate($this->apiRequest($role_token, 'acme-editor'));
    $this->assertNotNull($role_only);
    $this->assertTrue($acme($role_only), 'A role scope leaves other scopes to their own policies.');
  }

  /**
   * Permissions other modules' policies grant never widen a scope.
   *
   * The test module's policy comes after this module's in module order and
   * adds one permission while calculating and another while altering. This
   * module's policy is tagged to run last, so neither reaches a password
   * whose list leaves them out, while the owner keeps both and a list may
   * still name them.
   */
  public function testLaterPoliciesCannotWiden(): void {
    $granted = $this->createOwner([], 'acme-granted');
    $granted->addRole('editor');
    $granted->save();
    $this->assertTrue($granted->hasPermission(AcmeGrantAccessPolicy::CALCULATED));
    $this->assertTrue($granted->hasPermission(AcmeGrantAccessPolicy::ALTERED));
    $reports = $this->createPassword($granted, ['permissions' => ['access site reports']], 'Reports')->getPassword();
    $listed = $this->createPassword($granted, ['permissions' => ['access content', AcmeGrantAccessPolicy::ALTERED]], 'Listed')->getPassword();

    $account = $this->authenticate($this->apiRequest($reports, 'acme-granted'));
    $this->assertNotNull($account);
    $this->assertTrue($account->hasPermission('access site reports'));
    $this->assertFalse($account->hasPermission(AcmeGrantAccessPolicy::CALCULATED), 'Added while calculating, then cut by the list.');
    $this->assertFalse($account->hasPermission(AcmeGrantAccessPolicy::ALTERED), 'Added while altering, before this module altered.');

    $account = $this->authenticate($this->apiRequest($listed, 'acme-granted'));
    $this->assertNotNull($account);
    $this->assertTrue($account->hasPermission(AcmeGrantAccessPolicy::ALTERED), 'A list may name what another policy grants.');
    $this->assertFalse($account->hasPermission(AcmeGrantAccessPolicy::CALCULATED));
    $this->assertFalse($account->hasPermission('access site reports'));
  }

  /**
   * A password made for another account follows what its creator holds now.
   */
  public function testCreatorScopeFollowsCreator(): void {
    $support = Role::create(['id' => 'support', 'label' => 'Support'])
      ->grantPermission(ApplicationPasswordAuth::CREATE_FOR_OTHERS_PERMISSION)
      ->grantPermission('access content')
      ->grantPermission('access site reports');
    $support->save();
    $creator = $this->createOwner([], 'acme-support');
    $creator->addRole('support');
    $creator->addRole('editor');
    $creator->save();
    $both = ['access content', 'access site reports'];
    $options = ['permissions' => $both, 'notify' => FALSE];
    $listed = $this->manager->create($this->owner, 'Listed', $options, $creator)->getPassword();
    $editor = $this->manager->create($this->owner, 'Editor', $options + ['roles' => ['editor']], $creator)->getPassword();
    $own = $this->createPassword($this->owner, ['permissions' => $both], 'Own')->getPassword();

    $account = $this->authenticate($this->apiRequest($listed, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertTrue($account->hasPermission('access site reports'));
    $account = $this->authenticate($this->apiRequest($editor, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertContains('editor', $account->getRoles());

    // The creator loses a role: a role scope loses it too. Permissions the
    // creator still holds through another role are unaffected.
    $creator->removeRole('editor');
    $creator->save();
    $account = $this->authenticate($this->apiRequest($editor, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertSame([AccountInterface::AUTHENTICATED_ROLE], $account->getRoles());
    $this->assertFalse($account->hasPermission('access site reports'), 'Its only role in scope is gone.');
    $account = $this->authenticate($this->apiRequest($listed, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertTrue($account->hasPermission('access site reports'), 'Still held through the support role.');

    // The creator loses a permission: so does the password, on the next
    // request, though the owner still holds it.
    $support->revokePermission('access site reports')->save();
    $account = $this->authenticate($this->apiRequest($listed, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertTrue($account->hasPermission('access content'));
    $this->assertFalse($account->hasPermission('access site reports'));
    $account = $this->authenticate($this->apiRequest($own, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertTrue($account->hasPermission('access site reports'), "The owner's own password is not limited by anyone else.");

    // The creator may no longer create passwords for others: theirs stop
    // working until the permission is back.
    $support->revokePermission(ApplicationPasswordAuth::CREATE_FOR_OTHERS_PERMISSION)->save();
    $request = $this->apiRequest($listed, 'acme-editor');
    $this->assertNull($this->authenticate($request));
    $this->assertStringContainsString('can no longer grant it', (string) $this->getRefusal($request)?->getMessage());
    $this->assertNotNull($this->authenticate($this->apiRequest($own, 'acme-editor')));
    $support->grantPermission(ApplicationPasswordAuth::CREATE_FOR_OTHERS_PERMISSION)->save();
    $this->assertNotNull($this->authenticate($this->apiRequest($listed, 'acme-editor')));
  }

  /**
   * The scope can never add a permission the owner lacks.
   */
  public function testScopeCannotExceedOwner(): void {
    $token = $this->createPassword($this->owner, ['permissions' => ['access content']])->getPassword();
    $this->owner->removeRole('editor');
    $this->owner->save();
    $account = $this->authenticate($this->apiRequest($token, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertFalse($account->hasPermission('access content'));
  }

  /**
   * Super users lose "all permissions" under a permission or role scope.
   */
  public function testSuperUserIsLimited(): void {
    $root = User::load(1);
    $this->assertInstanceOf(UserInterface::class, $root);
    $root->addRole('editor');
    $root->save();
    $authenticated = Role::load(RoleInterface::AUTHENTICATED_ID);
    $this->assertInstanceOf(RoleInterface::class, $authenticated);
    $authenticated->grantPermission('use application passwords')->save();
    $this->assertTrue($root->hasPermission('administer site configuration'));
    $listed_token = $this->createPassword($root, ['permissions' => ['access content']], 'Listed')->getPassword();
    $role_token = $this->createPassword($root, ['roles' => ['editor']], 'Role')->getPassword();

    $listed = $this->authenticate($this->apiRequest($listed_token, 'acme-root'));
    $this->assertNotNull($listed);
    $this->assertTrue($listed->hasPermission('access content'));
    $this->assertFalse($listed->hasPermission('administer site configuration'));

    $role = $this->authenticate($this->apiRequest($role_token, 'acme-root'));
    $this->assertNotNull($role);
    $this->assertTrue($role->hasPermission('access site reports'));
    $this->assertFalse($role->hasPermission('administer site configuration'));
  }

  /**
   * A container rebuild during the request keeps the narrowed roles.
   *
   * Clearing all caches, or installing a module or a theme, rebuilds the
   * container. Core then restores the current user from its ID alone, as the
   * full user entity with every role the owner has, so role checks made
   * later in the same request saw roles the password was not given.
   */
  public function testScopeSurvivesContainerRebuild(): void {
    $role_token = $this->createPassword($this->owner, ['roles' => ['editor']], 'Role')->getPassword();
    $permission_token = $this->createPassword($this->owner, ['permissions' => ['access site reports']], 'Permission')->getPassword();
    $expected = [
      'role' => [AccountInterface::AUTHENTICATED_ROLE, 'editor'],
      'permission' => [AccountInterface::AUTHENTICATED_ROLE],
    ];
    foreach ($expected as $kind => $roles) {
      $token = $kind === 'role' ? $role_token : $permission_token;
      $this->assertNotNull($this->authenticate($this->apiRequest($token, 'acme-editor')));
      $this->assertEqualsCanonicalizing($roles, $this->container->get('current_user')->getRoles(), "Before, $kind scope.");

      $this->container->get('kernel')->rebuildContainer();
      $current_user = \Drupal::currentUser();
      $this->assertSame((int) $this->owner->id(), (int) $current_user->id());
      $this->assertEqualsCanonicalizing($roles, $current_user->getRoles(), "After, $kind scope.");
      $this->assertFalse($current_user->hasRole('reviewer'), "After, $kind scope.");
      $this->assertTrue($current_user->hasPermission('access site reports'), "After, $kind scope.");
      $this->assertFalse($current_user->hasPermission('view the administration theme'), "After, $kind scope.");
    }

    // An account switched in when the container is rebuilt is left alone: it
    // is not the password's owner, and core restores it by its own ID.
    $this->assertNotNull($this->authenticate($this->apiRequest($role_token, 'acme-editor')));
    \Drupal::service('account_switcher')->switchTo($this->twin);
    \Drupal::service('kernel')->rebuildContainer();
    $this->assertSame((int) $this->twin->id(), (int) \Drupal::currentUser()->id());
    $this->assertTrue(\Drupal::currentUser()->hasRole('reviewer'), 'The other account keeps its own roles.');
  }

  /**
   * Cache keys keep every scope apart from the session and from each other.
   */
  public function testCacheKeys(): void {
    $contexts = $this->container->get('cache_contexts_manager');
    $this->assertInstanceOf(ScopedUserCacheContext::class, $this->container->get('cache_context.user'));
    $keys = static fn (array $tokens): array => $contexts->convertTokensToKeys($tokens)->getKeys();
    // Created first: inside a limited request the owner is limited too.
    $first = $this->createPassword($this->owner, ['permissions' => ['access content']], 'First')->getPassword();
    $second = $this->createPassword($this->owner, ['permissions' => ['access site reports']], 'Second')->getPassword();
    $unscoped = $this->createPassword($this->owner, [], 'Unscoped')->getPassword();

    $this->container->get('current_user')->setAccount($this->owner);
    $this->makeMainRequest(Request::create('https://example.test/'));
    $session = $keys(['user', 'user.permissions']);
    $this->assertSame(['[user]=' . $this->owner->id()], $session, 'Without a scope, "user" is the plain ID.');
    $session_roles = $keys(['user.roles']);

    $this->authenticate($this->apiRequest($first, 'acme-editor'));
    $limited = $keys(['user', 'user.permissions']);
    $this->assertCount(1, $limited, 'The scoped "user" value implies the permissions again.');
    $this->assertStringStartsWith('[user]=' . $this->owner->id() . ':scope-', $limited[0]);
    $this->assertNotSame($session_roles, $keys(['user.roles']));

    $this->authenticate($this->apiRequest($second, 'acme-editor'));
    $this->assertNotSame($limited, $keys(['user', 'user.permissions']), 'Two scopes, two keys.');

    $this->authenticate($this->apiRequest($unscoped, 'acme-editor'));
    $this->assertSame($session, $keys(['user', 'user.permissions']), 'An unscoped password shares the session entries.');

    $this->container->get('current_user')->setAccount(new AnonymousUserSession());
    $this->assertSame('0', $this->container->get('cache_context.user.application_password')->getContext());
  }

  /**
   * Caches keyed only by roles never cross between a scope and other users.
   *
   * A password limited to permissions acts with only "authenticated" but
   * keeps its listed permissions, so "same roles" no longer means "same
   * permissions". Without the decorated "user.roles" context, an entry built
   * under the password would be served to every authenticated-only user.
   */
  public function testRoleKeyedCachesStayApart(): void {
    $cache = $this->container->get('variation_cache_factory')->get('default');
    $by_roles = (new CacheableMetadata())->addCacheContexts(['user.roles']);
    $ordinary = $this->createUser([], 'northwind-reader');
    $this->assertSame([AccountInterface::AUTHENTICATED_ROLE], $ordinary->getRoles());
    $token = $this->createPassword($this->owner, ['permissions' => ['access site reports']])->getPassword();

    $account = $this->authenticate($this->apiRequest($token, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertSame([AccountInterface::AUTHENTICATED_ROLE], $account->getRoles());
    $cache->set(['acme_report'], 'built with access site reports', $by_roles, $by_roles);

    // An ordinary authenticated-only user, in the next request: a miss.
    $this->makeMainRequest(Request::create('https://example.test/'));
    $this->container->get('current_user')->setAccount($ordinary);
    $this->assertFalse($cache->get(['acme_report'], $by_roles));
    $cache->set(['acme_report'], 'built without', $by_roles, $by_roles);

    // And the password still gets its own entry, not theirs.
    $this->authenticate($this->apiRequest($token, 'acme-editor'));
    $hit = $cache->get(['acme_report'], $by_roles);
    $this->assertInstanceOf(\stdClass::class, $hit);
    $this->assertSame('built with access site reports', $hit->data);

    // A single-role check is kept apart the same way, as is "is super user".
    $this->assertStringEndsWith(':' . ApplicationPasswordCacheContext::scopeFor($this->container->get('application_passwords.current'), $this->owner), $this->container->get('cache_context.user.roles')->getContext('authenticated'));
    $this->assertStringContainsString(':scope-', $this->container->get('cache_context.user.is_super_user')->getContext());
    $this->makeMainRequest(Request::create('https://example.test/'));
    $this->container->get('current_user')->setAccount($ordinary);
    $this->assertSame('true', $this->container->get('cache_context.user.roles')->getContext('authenticated'));
    $this->assertSame('0', $this->container->get('cache_context.user.is_super_user')->getContext());
  }

  /**
   * Persistently cached calculations never cross between scopes.
   */
  public function testCalculationsAreCachedPerScope(): void {
    $first = $this->createPassword($this->owner, ['permissions' => ['access content']], 'First')->getPassword();
    $second = $this->createPassword($this->owner, ['permissions' => ['access site reports']], 'Second')->getPassword();
    foreach ([1, 2] as $round) {
      $account = $this->authenticate($this->apiRequest($first, 'acme-editor'));
      $this->assertNotNull($account);
      $this->assertTrue($account->hasPermission('access content'), "Round $round.");
      $this->assertFalse($account->hasPermission('access site reports'), "Round $round.");
      $account = $this->authenticate($this->apiRequest($second, 'acme-editor'));
      $this->assertNotNull($account);
      $this->assertFalse($account->hasPermission('access content'), "Round $round.");
      $this->assertTrue($account->hasPermission('access site reports'), "Round $round.");
    }
    // Revoking a permission from the role reaches the cached calculation.
    $editor = Role::load('editor');
    $this->assertInstanceOf(RoleInterface::class, $editor);
    $editor->revokePermission('access site reports')->save();
    $account = $this->authenticate($this->apiRequest($second, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertFalse($account->hasPermission('access site reports'));
  }

  /**
   * Page Cache never sees a request that carries an application password.
   */
  public function testPageCachePolicy(): void {
    $page_cache = new DisallowApplicationPasswordRequests();
    $token = $this->createPassword($this->owner)->getPassword();
    $this->assertSame(RequestPolicyInterface::DENY, $page_cache->check($this->apiRequest($token, 'acme-editor')));
    $this->assertSame(RequestPolicyInterface::DENY, $page_cache->check($this->apiRequest($token, NULL)));
    $this->assertNull($page_cache->check($this->apiRequest('ordinary password', 'acme-editor')));
    $this->assertNull($page_cache->check(Request::create('https://example.test/')));
  }

}
