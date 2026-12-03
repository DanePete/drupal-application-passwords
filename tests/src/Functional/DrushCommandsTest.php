<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Functional;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Test\AssertMailTrait;
use Drupal\Core\Url;
use Drupal\Tests\BrowserTestBase;
use Drush\TestTraits\DrushTestTrait;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the Drush commands through the real drush binary.
 */
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class DrushCommandsTest extends BrowserTestBase {

  use AssertMailTrait;
  use DrushTestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['application_passwords'];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * Create prints only the password; list and revoke work for scripts.
   */
  public function testCreateListRevoke(): void {
    $owner = $this->drupalCreateUser(['use application passwords', 'access site reports'], 'acme-ci');

    $this->drush('application-passwords:create', ['acme-ci', 'Deploy pipeline'], [
      'expires' => '30d',
      'route-groups' => 'jsonapi,mcp',
      'permissions' => 'access site reports',
    ]);
    $token = $this->getOutput();
    $this->assertNotNull(Token::parse($token), 'Stdout is the password and nothing else.');
    $this->assertStringContainsString('Store it now', $this->getErrorOutput());

    $passwords = $this->manager()->loadForUser((int) $owner->id());
    $this->assertCount(1, $passwords);
    $password = reset($passwords);
    $this->assertSame('Deploy pipeline', $password->label());
    $this->assertSame(['jsonapi', 'mcp'], $password->getRouteGroups());
    $this->assertSame(['access site reports'], $password->getScopedPermissions());
    $this->assertEqualsWithDelta(time() + 30 * 86400, $password->getExpiry(), 120);

    $this->drush('ap-create', ['acme-ci', 'Nightly sync'], ['expires' => 'never', 'json' => NULL]);
    $json = $this->getOutputFromJSON();
    $this->assertIsArray($json);
    $this->assertNotNull(Token::parse((string) $json['password']));
    $this->assertNull($json['expires']);
    $this->assertSame('acme-ci', $json['user']);

    $this->drush('ap-list', [], ['format' => 'json', 'user' => 'acme-ci']);
    $rows = $this->getOutputFromJSON();
    $this->assertIsArray($rows);
    $this->assertCount(2, $rows);
    $this->assertStringNotContainsString(substr($token, 16), $this->getOutputRaw(), 'Lists never show secrets.');
    $this->assertSame('Deploy pipeline', $rows[(int) $password->id()]['label']);
    $this->assertSame('active', $rows[(int) $password->id()]['status']);
    $this->assertSame('jsonapi,mcp', $rows[(int) $password->id()]['route_groups']);
    $this->assertSame('command line', $rows[(int) $password->id()]['created_by']);
    $this->assertSame('authenticated', $rows[(int) $password->id()]['roles'], 'Limited to permissions: role checks see only "authenticated".');

    // The command line notifies the account, unless told not to.
    $this->assertCount(2, $this->getMails(['id' => 'application_passwords_created_for_you']));
    $role = $owner->getRoles(TRUE)[0];
    $this->drush('ap-create', ['acme-ci', 'With role'], ['roles' => $role, 'skip-notify' => NULL]);
    $this->assertCount(2, $this->getMails(['id' => 'application_passwords_created_for_you']));
    $passwords = $this->manager()->loadForUser((int) $owner->id());
    $with_role = reset($passwords);
    $this->assertInstanceOf(ApplicationPasswordInterface::class, $with_role);
    $this->assertSame([$role], $with_role->getScopedRoles());

    // Revoke by identifier, as found in a log.
    $this->drush('ap-revoke', [$password->getDisplayIdentifier()]);
    $this->assertStringContainsString('Revoked application password ' . $password->id(), $this->getOutput() . $this->getErrorOutput());
    $this->assertSame(2, $this->manager()->countForUser((int) $owner->id()));

    // Unknown passwords fail without echoing what was given.
    $this->drush('ap-revoke', [$token], [], NULL, NULL, 1);
    $this->assertStringNotContainsString(substr($token, 16), $this->getOutput() . $this->getErrorOutput());
    $this->assertStringContainsString(substr($token, 0, 16) . '…', $this->getOutput() . $this->getErrorOutput());

    $this->drush('ap-revoke', [], ['user' => 'acme-ci', 'yes' => NULL]);
    $this->assertSame(0, $this->manager()->countForUser((int) $owner->id()));
    $this->drush('ap-create', ['acme-ci', 'Later'], ['skip-notify' => NULL]);
    $this->drush('ap-revoke', [], ['user' => 'acme-ci', 'yes' => NULL]);
    $this->assertSame(0, $this->manager()->countForUser((int) $owner->id()));

    // Bad input fails with a readable message and creates nothing.
    $this->drush('ap-create', ['acme-ci', 'Bad'], ['expires' => 'soon'], NULL, NULL, 1);
    $this->assertStringContainsString('Cannot read the expiry', $this->getErrorOutput());
    $this->drush('ap-create', ['acme-ci', 'Bad'], ['expires' => '2027-02-30'], NULL, NULL, 1);
    $this->assertStringContainsString('"2027-02-30" is not a valid date.', $this->getErrorOutput());
    $this->drush('ap-create', ['northwind-nobody', 'Bad'], [], NULL, NULL, 1);
    $this->assertStringContainsString('No account matches', $this->getErrorOutput());
    $this->drush('ap-create', ['acme-ci', 'Bad'], ['permissions' => 'administer users'], NULL, NULL, 1);
    $this->assertStringContainsString('only be limited to permissions its owner has', $this->getErrorOutput());
    $this->assertSame(0, $this->manager()->countForUser((int) $owner->id()));
  }

  /**
   * An account is found by any of its identifiers, never a different one.
   *
   * User names may hold "@" or be all digits. Such a name must still find
   * its account, and a text that names one account by its name and another
   * by its email address must not mint or revoke a password of either.
   */
  public function testAccountLookupIsUnambiguous(): void {
    $ops = $this->drupalCreateUser(['use application passwords'], 'acme-ops@example.test');
    $ops->setEmail('acme-mailbox@example.test')->save();
    $this->drush('ap-create', ['acme-ops@example.test', 'Ops'], ['skip-notify' => NULL]);
    $this->assertSame(1, $this->manager()->countForUser((int) $ops->id()), 'A user name with "@" finds its account.');

    $admin = $this->drupalCreateUser(['use application passwords'], 'northwind-admin');
    $admin->setEmail('acme-ops@example.test')->save();
    $this->drush('ap-create', ['acme-ops@example.test', 'Ops 2'], ['skip-notify' => NULL], NULL, NULL, 1);
    $this->assertStringContainsString('matches more than one account', $this->getErrorOutput());
    $this->assertSame(0, $this->manager()->countForUser((int) $admin->id()), 'Nothing is created for the account the email address names.');
    $this->assertSame(1, $this->manager()->countForUser((int) $ops->id()));
    $this->drush('ap-revoke', [], ['user' => 'acme-ops@example.test', 'yes' => NULL], NULL, NULL, 1);
    $this->assertSame(1, $this->manager()->countForUser((int) $ops->id()), 'Nothing is revoked either.');

    // A user name that is another account's user ID is ambiguous too.
    $numbered = $this->drupalCreateUser(['use application passwords'], (string) $admin->id());
    $this->drush('ap-create', [(string) $admin->id(), 'Numbered'], ['skip-notify' => NULL], NULL, NULL, 1);
    $this->assertSame(0, $this->manager()->countForUser((int) $numbered->id()));
    $this->assertSame(0, $this->manager()->countForUser((int) $admin->id()));
    $this->drush('ap-create', [(string) $numbered->id(), 'Numbered'], ['skip-notify' => NULL]);
    $this->assertSame(1, $this->manager()->countForUser((int) $numbered->id()));
  }

  /**
   * Sanitizing a copy of the database erases client addresses.
   *
   * The last-used address of each password and the failed attempts counted
   * per address are personal data; the passwords themselves keep working.
   */
  public function testSqlSanitizeErasesClientAddresses(): void {
    $this->config('application_passwords.settings')->set('allow_insecure', TRUE)->save();
    $owner = $this->drupalCreateUser(['use application passwords'], 'acme-sync');
    $new = $this->manager()->create($owner, 'Acme sync', ['notify' => FALSE]);
    $id = (int) $new->applicationPassword->id();
    $this->manager()->recordUse($new->applicationPassword, '203.0.113.7');
    $flood = \Drupal::flood();
    $flood->register(ApplicationPasswordAuth::FLOOD_EVENT, 3600, 'ip-198.51.100.9');
    $stored = fn (string $column): mixed => \Drupal::database()->select('application_password', 'ap')
      ->fields('ap', [$column])
      ->condition('id', $id)
      ->execute()
      ?->fetchField();
    $this->assertSame('203.0.113.7', $stored('last_used_ip'));
    $last_used = $stored('last_used');
    $this->assertFalse($flood->isAllowed(ApplicationPasswordAuth::FLOOD_EVENT, 1, 3600, 'ip-198.51.100.9'));

    $this->drush('sql:sanitize', [], ['yes' => NULL]);
    $this->assertStringContainsString('Erase the last-used IP addresses of application passwords', $this->getOutput() . $this->getErrorOutput());
    $this->assertStringContainsString('last-used IP addresses and failed attempts per IP address erased', $this->getOutput() . $this->getErrorOutput());
    $this->assertNull($stored('last_used_ip'));
    $this->assertEquals($last_used, $stored('last_used'), 'When it was last used is kept.');
    $this->assertTrue($flood->isAllowed(ApplicationPasswordAuth::FLOOD_EVENT, 1, 3600, 'ip-198.51.100.9'));

    // The password still authenticates, by itself and with its account name.
    $url = Url::fromRoute('application_passwords.introspect')->setAbsolute()->toString();
    $bearer = [RequestOptions::HEADERS => ['Authorization' => 'Bearer ' . $new->getPassword()]];
    $basic = [RequestOptions::AUTH => ['acme-sync', $new->getPassword()]];
    foreach ([$bearer, $basic] as $credentials) {
      $response = $this->getHttpClient()->request('GET', $url, $credentials + [RequestOptions::HTTP_ERRORS => FALSE]);
      $this->assertSame(200, $response->getStatusCode());
      $this->assertSame('Acme sync', json_decode((string) $response->getBody(), TRUE)['name']);
    }
  }

  /**
   * Returns the manager, with fresh entity caches after drush changed data.
   */
  protected function manager(): ApplicationPasswordManagerInterface {
    \Drupal::entityTypeManager()->getStorage('application_password')->resetCache();
    return \Drupal::service(ApplicationPasswordManagerInterface::class);
  }

}
