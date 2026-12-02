<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Functional;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Test\AssertMailTrait;
use Drupal\Tests\BrowserTestBase;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the pages for creating, listing and revoking application passwords.
 */
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class UserInterfaceTest extends BrowserTestBase {

  use AssertMailTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['application_passwords', 'block', 'help', 'dblog'];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * An account that may use application passwords.
   */
  protected UserInterface $owner;

  /**
   * An administrator of application passwords.
   */
  protected UserInterface $admin;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $owner = $this->drupalCreateUser(['use application passwords', 'access site reports'], 'acme-owner');
    $admin = $this->drupalCreateUser([
      'administer application passwords',
      'revoke any application password',
      'create application passwords for other accounts',
      'administer site configuration',
      'access administration pages',
      'access site reports',
      'access help pages',
    ], 'acme-admin');
    $this->owner = $owner;
    $this->admin = $admin;
    $this->drupalPlaceBlock('local_tasks_block');
    $this->drupalPlaceBlock('local_actions_block');
  }

  /**
   * Every route denies the wrong people and allows the right ones.
   */
  public function testRouteAccess(): void {
    $other = $this->drupalCreateUser(['use application passwords'], 'northwind-other');
    $plain = $this->drupalCreateUser([], 'acme-plain');
    $password = $this->manager()->create($this->owner, 'Acme sync')->applicationPassword;
    $uid = $this->owner->id();
    $user_pages = [
      "/user/$uid/application-passwords",
      "/user/$uid/application-passwords/add",
      "/user/$uid/application-passwords/revoke-all",
      "/user/$uid/application-passwords/{$password->id()}/revoke",
    ];
    $admin_pages = ['/admin/people/application-passwords', '/admin/config/people/application-passwords'];

    foreach (array_merge($user_pages, $admin_pages) as $path) {
      $this->drupalGet($path);
      $this->assertSession()->statusCodeEquals(403);
    }
    // The introspection endpoint answers only to an application password.
    $this->drupalGet('/application-passwords/introspect');
    $this->assertSession()->statusCodeEquals(403);

    foreach ([$plain, $other] as $account) {
      $this->drupalLogin($account);
      foreach (array_merge($user_pages, $admin_pages) as $path) {
        $this->drupalGet($path);
        $this->assertSession()->statusCodeEquals(403);
      }
    }

    $this->drupalLogin($this->owner);
    foreach ($user_pages as $path) {
      $this->drupalGet($path);
      $this->assertSession()->statusCodeEquals(200);
    }
    foreach ($admin_pages as $path) {
      $this->drupalGet($path);
      $this->assertSession()->statusCodeEquals(403);
    }
    // The introspection endpoint refuses browser sessions.
    $this->drupalGet('/application-passwords/introspect');
    $this->assertSession()->statusCodeEquals(403);

    $this->drupalLogin($this->admin);
    foreach (array_merge($user_pages, $admin_pages) as $path) {
      $this->drupalGet($path);
      $this->assertSession()->statusCodeEquals(200);
    }

    // Each split permission opens only its own pages.
    [$list, $add, $revoke_all, $revoke] = $user_pages;
    [$overview, $settings] = $admin_pages;
    // Status codes for list, add, revoke all, revoke, overview, settings.
    $expected = [
      'revoke any application password' => [200, 403, 200, 200, 200, 403],
      'create application passwords for other accounts' => [200, 200, 403, 403, 403, 403],
      'administer application passwords' => [403, 403, 403, 403, 403, 200],
    ];
    $paths = [$list, $add, $revoke_all, $revoke, $overview, $settings];
    foreach ($expected as $permission => $statuses) {
      $this->drupalLogin($this->drupalCreateUser([$permission]));
      foreach (array_combine($paths, $statuses) as $path => $status) {
        $this->drupalGet($path);
        $this->assertSession()->statusCodeEquals($status);
      }
    }

    // The button to revoke everything is shown only to those who may use
    // it: creating for others lets someone see the list, not empty it.
    $this->drupalLogin($this->drupalCreateUser(['create application passwords for other accounts']));
    $this->drupalGet($list);
    $this->assertSession()->pageTextContains('Acme sync');
    $this->assertSession()->linkNotExists('Revoke the application password');

    $this->drupalLogin($this->admin);
    $this->drupalGet($list);
    $this->assertSession()->linkExists('Revoke the application password');
    // A password under the wrong account, unknown and malformed accounts.
    $this->drupalGet("/user/{$other->id()}/application-passwords/{$password->id()}/revoke");
    $this->assertSession()->statusCodeEquals(403);
    $this->drupalGet('/user/99999/application-passwords');
    $this->assertSession()->statusCodeEquals(404);
    $this->drupalGet('/user/acme/application-passwords');
    $this->assertSession()->statusCodeEquals(404);
    $this->drupalGet('/user/0/application-passwords');
    $this->assertSession()->statusCodeEquals(403);
  }

  /**
   * A new password is shown once and stored nowhere in plain text.
   */
  public function testCreateShowsPasswordOnce(): void {
    $this->drupalLogin($this->owner);
    $this->drupalGet("/user/{$this->owner->id()}");
    $this->clickLink('Application passwords');
    $this->assertSession()->pageTextContains('You have no application passwords yet.');
    $this->clickLink('Add application password');

    $this->submitForm(['label' => 'Acme laptop', 'expiration' => '30'], 'Create application password');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->pageTextContains('Application password created');
    $this->assertSession()->pageTextContains('It is not stored anywhere and will not be shown again.');
    $this->assertStringContainsString('no-store', (string) $this->getSession()->getResponseHeader('Cache-Control'));

    $input = $this->assertSession()->elementExists('css', 'input[data-application-passwords-value]');
    $token = (string) $input->getAttribute('value');
    $this->assertNotNull(Token::parse($token));
    $this->assertSame('readonly', $input->getAttribute('readonly'));
    $this->assertSession()->pageTextContains('Use it with the user name acme-owner, or on its own as a bearer token.');
    // Not inside a form, so Enter cannot submit and create another.
    $this->assertSession()->elementNotExists('css', 'form input[data-application-passwords-value]');
    $this->assertSession()->elementAttributeContains('css', '[data-application-passwords-copy]', 'hidden', 'hidden');

    $passwords = $this->manager()->loadForUser((int) $this->owner->id());
    $this->assertCount(1, $passwords);
    $password = reset($passwords);
    $this->assertSame('Acme laptop', $password->label());
    $this->assertEqualsWithDelta(\Drupal::time()->getCurrentTime() + 30 * 86400, $password->getExpiry(), 60);

    // The secret appears in no table at all: not the form cache, sessions,
    // render caches or the log.
    $secret = substr($token, 4 + Token::SELECTOR_LENGTH, Token::SECRET_LENGTH);
    $database = \Drupal::database();
    $tables = $database->schema()->findTables('%');
    $this->assertNotEmpty($tables);
    foreach ($tables as $table) {
      foreach ($database->select($table, 't')->fields('t')->execute() ?? [] as $row) {
        $this->assertStringNotContainsString($secret, serialize((array) $row), "The secret is in $table.");
      }
    }

    // The list never shows it again.
    $this->clickLink('Done');
    $this->assertSession()->pageTextContains('Acme laptop');
    $this->assertSession()->pageTextContains($password->getDisplayIdentifier());
    $this->assertSession()->pageTextNotContains($secret);
    $this->assertSession()->pageTextContains('Never used');

    // With bearer tokens turned off, the new password is not described as
    // one: sent that way it would be ignored.
    $this->config('application_passwords.settings')->set('accept_bearer', FALSE)->save();
    $this->clickLink('Add application password');
    $this->submitForm(['label' => 'Acme desktop', 'expiration' => '30'], 'Create application password');
    $this->assertSession()->pageTextContains('Application password created');
    $this->assertSession()->pageTextContains('Use it with the user name acme-owner.');
    $this->assertSession()->pageTextNotContains('bearer token');
  }

  /**
   * Scopes and a custom expiry are saved as chosen.
   */
  public function testCreateWithScopes(): void {
    $this->drupalLogin($this->owner);
    $date = date('Y-m-d', \Drupal::time()->getCurrentTime() + 10 * 86400);
    $this->drupalGet("/user/{$this->owner->id()}/application-passwords/add");
    $this->submitForm([
      'label' => 'Northwind MCP',
      'expiration' => 'custom',
      'expiration_date' => $date,
      'route_groups[mcp]' => TRUE,
      'route_groups[jsonapi]' => TRUE,
      'permission_scope' => 'limited',
      'permissions[system][list][access site reports]' => TRUE,
      'allowed_ips' => "203.0.113.0/24\n2001:db8::/32",
    ], 'Create application password');
    $this->assertSession()->pageTextContains('Application password created');

    $passwords = $this->manager()->loadForUser((int) $this->owner->id());
    $password = reset($passwords);
    $this->assertInstanceOf(ApplicationPasswordInterface::class, $password);
    $this->assertEqualsCanonicalizing(['jsonapi', 'mcp'], $password->getRouteGroups());
    $this->assertSame(['access site reports'], $password->getScopedPermissions());
    $this->assertSame(['203.0.113.0/24', '2001:db8::/32'], $password->getAllowedIps());
    $this->assertSame($date, date('Y-m-d', (int) $password->getExpiry()));

    $this->drupalGet("/user/{$this->owner->id()}/application-passwords");
    $this->assertSession()->pageTextContains('APIs: JSON:API, MCP');
    $this->assertSession()->pageTextContains('1 permission: View site reports');
    $this->assertSession()->pageTextContains('Only from 203.0.113.0/24, 2001:db8::/32');

    // A password limited to roles has those roles' permissions, which the
    // summary must not call all of the owner's.
    $role = $this->owner->getRoles(TRUE)[0];
    $by_role = $this->manager()->create($this->owner, 'Acme by role', ['roles' => [$role]])->applicationPassword;
    $unlimited = $this->manager()->create($this->owner, 'Acme unlimited')->applicationPassword;
    $this->drupalGet("/user/{$this->owner->id()}/application-passwords");
    $row = 'tr[data-application-password-id="' . $by_role->id() . '"]';
    $this->assertSession()->elementTextContains('css', $row, 'All permissions of those roles');
    $this->assertSession()->elementTextNotContains('css', $row, "All of the owner's permissions");
    $row = 'tr[data-application-password-id="' . $unlimited->id() . '"]';
    $this->assertSession()->elementTextContains('css', $row, "All of the owner's permissions");
  }

  /**
   * Creating for another account: capped, recorded and announced.
   */
  public function testCreateForAnotherAccount(): void {
    $support = $this->drupalCreateUser(['create application passwords for other accounts', 'access site reports'], 'acme-support');
    $this->drupalLogin($support);
    $this->drupalGet("/user/{$this->owner->id()}/application-passwords/add");
    $this->assertSession()->pageTextContains("This password will act as acme-owner, so it can also read and edit that account's own content, settings and profile, email address included");
    $this->assertSession()->pageTextContains('loses any you lose later');
    $this->assertSession()->pageTextContains('The 1 permission you both have now');
    $this->assertSession()->fieldNotExists('permissions[application_passwords][list][use application passwords]');
    $this->submitForm(['label' => 'Support sync', 'expiration' => '7'], 'Create application password');
    $this->assertSession()->pageTextContains('Application password created');

    $passwords = $this->manager()->loadForUser((int) $this->owner->id());
    $password = reset($passwords);
    $this->assertInstanceOf(ApplicationPasswordInterface::class, $password);
    $this->assertSame(['access site reports'], $password->getScopedPermissions());
    $this->assertSame((int) $support->id(), $password->getCreatorId());

    $mails = $this->getMails(['id' => 'application_passwords_created_for_you']);
    $this->assertCount(1, $mails);
    $this->assertSame($this->owner->getEmail(), $mails[0]['to']);
    $this->assertStringContainsString('acme-support created the application password "Support sync"', (string) $mails[0]['body']);

    // The owner sees who made it.
    $this->drupalLogin($this->owner);
    $this->drupalGet("/user/{$this->owner->id()}/application-passwords");
    $this->assertSession()->elementTextContains('css', 'tr[data-application-password-id="' . $password->id() . '"]', 'acme-support');
  }

  /**
   * Invalid input is rejected with messages next to the fields.
   */
  public function testValidationErrors(): void {
    $this->manager()->create($this->owner, 'Acme sync');
    $this->drupalLogin($this->owner);
    $add = "/user/{$this->owner->id()}/application-passwords/add";

    $this->drupalGet($add);
    $this->submitForm(['label' => 'acme SYNC'], 'Create application password');
    $this->assertSession()->pageTextContains('This account already has an application password named acme SYNC.');

    $this->submitForm(['label' => 'Limited', 'permission_scope' => 'limited'], 'Create application password');
    $this->assertSession()->pageTextContains('Choose at least one permission');

    $this->submitForm(['label' => 'IPs', 'allowed_ips' => 'example.test'], 'Create application password');
    $this->assertSession()->pageTextContains('These are not IP addresses or CIDR ranges: example.test.');

    $this->submitForm(['label' => 'Dated', 'expiration' => 'custom'], 'Create application password');
    $this->assertSession()->pageTextContains('Choose an expiry date.');

    $this->submitForm(['label' => 'Past', 'expiration' => 'custom', 'expiration_date' => '2001-01-01'], 'Create application password');
    $this->assertSession()->pageTextContains('The expiry must be in the future.');

    // A browser without a date picker sends whatever was typed: never a 500.
    foreach (['2026-02-31', 'not-a-date', '99999-01-01', '2027-13-01'] as $bad) {
      $this->submitForm(['label' => 'Bad date', 'expiration' => 'custom', 'expiration_date' => $bad], 'Create application password');
      $this->assertSession()->statusCodeEquals(200);
      $this->assertSession()->pageTextContains("$bad is not a valid date.");
    }

    // A real date past what the database can store (19 January 2038 on
    // MySQL, MariaDB and PostgreSQL) gets a message, not a database error.
    $this->submitForm(['label' => 'Far future', 'expiration' => 'custom', 'expiration_date' => '2040-01-01'], 'Create application password');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->pageTextContains('The expiry is too far in the future');
    $this->assertSession()->pageTextNotContains('Application password created');

    $this->assertSame(1, $this->manager()->countForUser((int) $this->owner->id()));

    // A maximum lifetime removes "Never" and longer presets.
    $this->config('application_passwords.settings')->set('max_lifetime', 60 * 86400)->set('default_lifetime', 30 * 86400)->save();
    $this->drupalGet($add);
    $this->assertSession()->optionNotExists('expiration', 'never');
    $this->assertSession()->optionNotExists('expiration', '90');
    $this->assertSession()->optionExists('expiration', '60');
    $this->assertTrue($this->assertSession()->optionExists('expiration', '30')->isSelected());

    // At the per-account limit the form says so before anything is typed.
    $this->config('application_passwords.settings')->set('max_per_user', 1)->save();
    $this->drupalGet($add);
    $this->assertSession()->pageTextContains('This account already has the maximum of 1 application password.');
    $this->assertTrue($this->assertSession()->buttonExists('Create application password')->hasAttribute('disabled'));
  }

  /**
   * Revoking one and revoking all.
   */
  public function testRevoke(): void {
    $first = $this->manager()->create($this->owner, 'Acme first')->applicationPassword;
    $this->manager()->create($this->owner, 'Acme second');
    $this->manager()->create($this->owner, 'Acme third');
    $this->drupalLogin($this->owner);
    $this->drupalGet("/user/{$this->owner->id()}/application-passwords");

    $this->getSession()->getPage()->find('css', 'tr[data-application-password-id="' . $first->id() . '"]')?->clickLink('Revoke Acme first');
    $this->assertSession()->pageTextContains('Revoke the application password Acme first?');
    $this->assertSession()->pageTextContains('Anything using it stops working on its next request.');
    $this->submitForm([], 'Revoke');
    $this->assertSession()->pageTextContains('Revoked the application password Acme first.');
    $this->assertSession()->elementNotExists('css', 'tr[data-application-password-id="' . $first->id() . '"]');
    $this->assertSame(2, $this->manager()->countForUser((int) $this->owner->id()));

    $this->clickLink('Revoke all 2 application passwords');
    $this->assertSession()->pageTextContains('Revoke all 2 application passwords of acme-owner?');
    $this->submitForm([], 'Revoke all');
    $this->assertSession()->pageTextContains('Revoked 2 application passwords.');
    $this->assertSession()->pageTextContains('You have no application passwords yet.');
    $this->assertSame(0, $this->manager()->countForUser((int) $this->owner->id()));

    $this->drupalGet("/user/{$this->owner->id()}/application-passwords/revoke-all");
    $this->assertSession()->pageTextContains('There are no application passwords to revoke.');
    $this->assertSession()->buttonNotExists('Revoke all');
  }

  /**
   * Administrators see everyone's and can trace a leaked password.
   */
  public function testAdminOverviewSearch(): void {
    $other = $this->drupalCreateUser(['use application passwords'], 'northwind-ci');
    $leaked = $this->manager()->create($this->owner, 'Acme deploy');
    $this->manager()->create($other, 'Northwind nightly');

    $this->drupalLogin($this->admin);
    $this->drupalGet('/admin/people/application-passwords');
    $this->assertSession()->pageTextContains('Acme deploy');
    $this->assertSession()->pageTextContains('Northwind nightly');
    $this->assertSession()->linkExists('acme-owner');

    $this->submitForm(['search' => 'northwind'], 'Search');
    $this->assertSession()->pageTextContains('Northwind nightly');
    $this->assertSession()->pageTextNotContains('Acme deploy');

    // Whatever shape the leak has, the address keeps only the identifier,
    // and the secret reaches neither the log nor the form cache.
    $token = $leaked->getPassword();
    $secret = substr($token, 4 + Token::SELECTOR_LENGTH, Token::SECRET_LENGTH);
    $shapes = [
      $token,
      '"' . $token . '"',
      "'" . $token . "'",
      'APP_PASSWORD=' . $token,
      'Bearer ' . $token,
      'Authorization: Bearer ' . $token,
      'acme-owner:' . $token,
      '{"token":"' . $token . '"}',
      'https://acme-owner:' . $token . '@example.test/',
      'Authorization: Basic ' . base64_encode('acme-owner:' . $token),
      // A whole log line, with the password well past 128 characters.
      '2026-11-26 10:00:00 worker-3 POST https://example.test/jsonapi/node/article?include=field_tags status=401 attempt=3 Authorization: Bearer ' . $token,
    ];
    foreach ($shapes as $shape) {
      $this->submitForm(['search' => $shape], 'Search');
      $url = $this->getSession()->getCurrentUrl();
      $this->assertStringContainsString('search=dap_' . $leaked->applicationPassword->getSelector(), $url, $shape);
      $this->assertStringNotContainsString($secret, $url);
      $this->assertStringNotContainsString(rawurlencode($secret), $url);
      $this->assertSession()->pageTextContains('Acme deploy');
      $this->assertSession()->pageTextNotContains('Northwind nightly');
      $this->assertSession()->pageTextNotContains($secret);
    }
    $database = \Drupal::database();
    // Tables a site creates on first use may not exist yet: then nothing
    // was stored in them.
    foreach (['watchdog', 'key_value_expire', 'sessions'] as $table) {
      if (!$database->schema()->tableExists($table)) {
        continue;
      }
      foreach ($database->select($table, 't')->fields('t')->execute() ?? [] as $row) {
        $this->assertStringNotContainsString($secret, serialize((array) $row), "The secret is in $table.");
      }
    }

    // Something that may be a secret but names no password is dropped.
    $this->submitForm(['search' => 'Authorization: Bearer eyJhbGciOiJSUzI1NiJ9' . str_repeat('x', 40)], 'Search');
    $this->assertStringNotContainsString('search=', $this->getSession()->getCurrentUrl());
    $this->assertSession()->pageTextContains('No application password or identifier was found in that text');
    $this->assertSession()->pageTextNotContains('eyJhbGciOiJSUzI1NiJ9');

    // A secret in a hand-made address is not searched.
    $this->drupalGet('/admin/people/application-passwords', ['query' => ['search' => 'x' . $secret]]);
    $this->assertSession()->pageTextContains('That search was ignored because it may contain a secret.');
    $this->assertSession()->fieldValueEquals('search', '');

    $this->submitForm(['search' => 'nobody-at-all'], 'Search');
    $this->assertSession()->pageTextContains('No application passwords match the search.');

    // Administrators revoke others' passwords from the overview.
    $this->clickLink('Reset');
    $this->getSession()->getPage()->find('css', 'tr[data-application-password-id="' . $leaked->applicationPassword->id() . '"]')?->clickLink('Revoke Acme deploy');
    $this->submitForm([], 'Revoke');
    $this->assertSession()->pageTextContains('Revoked the application password Acme deploy.');
    $this->assertSame(0, $this->manager()->countForUser((int) $this->owner->id()));
  }

  /**
   * The settings form saves durations in seconds and edits route groups.
   */
  public function testSettingsForm(): void {
    $this->drupalLogin($this->admin);
    $this->drupalGet('/admin/config/people/application-passwords');
    $this->assertSession()->fieldValueEquals('route_groups[0][id]', 'rest');
    $this->assertSession()->fieldValueEquals('route_groups[4][id]', '');

    $this->submitForm([
      'max_lifetime' => '90',
      'default_lifetime' => '0',
    ], 'Save configuration');
    $this->assertSession()->pageTextContains('The suggested lifetime must be between 1 and the maximum lifetime, 90 days.');

    $this->submitForm([
      'max_lifetime' => '90',
      'default_lifetime' => '30',
      'flood_window' => '30',
      'ip_retention' => '7',
      'route_groups[2][id]' => '',
      'route_groups[2][label]' => '',
      'route_groups[2][routes]' => '',
      'route_groups[4][id]' => 'acme_api',
      'route_groups[4][label]' => 'Acme API',
      'route_groups[4][routes]' => "acme.api.*\nacme.status",
      'route_groups[4][accept]' => 'always',
      'route_groups[1][accept]' => 'never',
      'require_route_group' => TRUE,
      'notify_owner' => FALSE,
      'flood_limit' => '20',
    ], 'Save configuration');
    $this->assertSession()->pageTextContains('The configuration options have been saved.');

    $config = $this->config('application_passwords.settings');
    $this->assertSame(90 * 86400, $config->get('max_lifetime'));
    $this->assertSame(30 * 86400, $config->get('default_lifetime'));
    $this->assertSame(1800, $config->get('flood.window'));
    $this->assertSame(7 * 86400, $config->get('ip_retention'));
    $this->assertSame(['rest', 'jsonapi', 'mcp', 'acme_api'], array_keys($config->get('route_groups')));
    $this->assertSame(['label' => 'Acme API', 'routes' => ['acme.api.*', 'acme.status'], 'accept' => 'always'], $config->get('route_groups')['acme_api']);
    $this->assertSame('never', $config->get('route_groups')['jsonapi']['accept']);
    $this->assertTrue($config->get('require_route_group'));
    $this->assertFalse($config->get('notify_owner'));
    $this->assertSame(20, $config->get('flood.limit'));

    $this->submitForm([
      'route_groups[4][id]' => 'Bad ID',
      'route_groups[4][label]' => 'Everything',
      'route_groups[4][routes]' => '*',
    ], 'Save configuration');
    $this->assertSession()->pageTextContains('Route group IDs start with a lowercase letter');
    $this->assertSession()->pageTextContains('* would match every route.');
  }

  /**
   * Account form notice, status report and help.
   */
  public function testNoticesStatusAndHelp(): void {
    $this->manager()->create($this->owner, 'Acme sync');
    $this->drupalLogin($this->owner);
    $this->drupalGet("/user/{$this->owner->id()}/edit");
    $this->assertSession()->pageTextContains('Changing the password also revokes this account’s application password.');

    $this->drupalLogin($this->admin);
    $this->drupalGet('/admin/reports/status');
    $this->assertSession()->pageTextContains('Application passwords over HTTP');
    $this->assertSession()->pageTextContains('Refused; HTTPS only');
    $this->assertSession()->pageTextContains('Application passwords in use');
    $this->assertSession()->pageTextContains('1 active password');

    $this->drupalGet('/admin/help/application_passwords');
    $this->assertSession()->pageTextContains('Application Passwords gives each user named, revocable credentials');
  }

  /**
   * Returns the manager service.
   */
  protected function manager(): ApplicationPasswordManagerInterface {
    return \Drupal::service(ApplicationPasswordManagerInterface::class);
  }

}
