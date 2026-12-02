<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\ApplicationPasswordManager;
use Drupal\application_passwords\Event\ApplicationPasswordCreatedEvent;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\Event\ApplicationPasswordRevokedEvent;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Database\Statement\FetchAs;
use Drupal\Core\Logger\RfcLogLevel;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests creating, finding, recording and revoking application passwords.
 */
#[CoversClass(ApplicationPasswordManager::class)]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class ApplicationPasswordManagerTest extends ApplicationPasswordsKernelTestBase {

  /**
   * Only a hash is stored; the plain text appears in no table.
   */
  public function testCreateStoresOnlyHash(): void {
    $owner = $this->createOwner([], 'acme-bot');
    $new = $this->createPassword($owner);
    $token = $new->getPassword();
    $entity = $new->applicationPassword;
    $secret = substr($token, 4 + Token::SELECTOR_LENGTH, Token::SECRET_LENGTH);

    $this->assertNotNull(Token::parse($token));
    $this->assertSame(substr($token, 4, Token::SELECTOR_LENGTH), $entity->getSelector());
    $this->assertMatchesRegularExpression('/^sha256:[0-9a-f]{64}$/', $entity->getSecretHash());

    $database = $this->container->get('database');
    $tables = [
      'application_password',
      'application_password__route_groups',
      'application_password__permissions',
      'application_password__allowed_ips',
    ];
    foreach ($tables as $table) {
      foreach ($database->select($table, 't')->fields('t')->execute()?->fetchAll(FetchAs::Associative) ?? [] as $row) {
        $this->assertStringNotContainsString($secret, serialize($row), "No plain text in $table.");
      }
    }
    $this->assertSame((int) $entity->id(), (int) $this->manager->findByToken($token)?->id());
    $this->assertSame((int) $entity->id(), (int) $this->manager->findByToken(" $token\n")?->id());
  }

  /**
   * Scopes are stored and come back from the snapshot.
   */
  public function testCreateWithScopes(): void {
    $owner = $this->createOwner(['access content'], 'northwind-agent');
    $expires = $this->container->get('datetime.time')->getCurrentTime() + 3600;
    $entity = $this->createPassword($owner, [
      'expires' => $expires,
      'route_groups' => ['jsonapi', 'mcp', 'jsonapi'],
      'permissions' => ['access content'],
      'allowed_ips' => ['203.0.113.0/24', '2001:db8::/32'],
    ], '  Northwind MCP  ')->applicationPassword;

    $entity = $this->container->get('entity_type.manager')->getStorage('application_password')->loadUnchanged((int) $entity->id());
    $this->assertInstanceOf(ApplicationPasswordInterface::class, $entity);
    $this->assertSame('Northwind MCP', $entity->label());
    $this->assertSame(['jsonapi', 'mcp'], $entity->getRouteGroups());
    $this->assertSame(['access content'], $entity->getScopedPermissions());
    $this->assertTrue($entity->hasPermissionScope());
    $this->assertSame(['203.0.113.0/24', '2001:db8::/32'], $entity->getAllowedIps());
    $this->assertSame($expires, $entity->getExpiry());
    $this->assertFalse($entity->isExpired($expires - 1));
    $this->assertTrue($entity->isExpired($expires));
    $this->assertNull($entity->getLastUsedTime());
    $this->assertSame((int) $owner->id(), (int) $entity->getOwnerId());
  }

  /**
   * The site's rules are enforced, with an error per problem.
   */
  public function testValidation(): void {
    $owner = $this->createOwner(['access content'], 'acme-ci');
    $now = $this->container->get('datetime.time')->getCurrentTime();

    $valid = [
      'expires' => $now + 60,
      'route_groups' => ['rest'],
      'permissions' => ['access content'],
      'allowed_ips' => ['192.0.2.1'],
    ];
    $this->assertSame([], $this->manager->validate($owner, 'Acme CI', $valid));

    $this->assertArrayHasKey('label', $this->manager->validate($owner, '   '));
    $this->assertArrayHasKey('label', $this->manager->validate($owner, str_repeat('a', 129)));
    $this->assertSame([], $this->manager->validate($owner, str_repeat('a', 128)));
    $this->assertArrayHasKey('expires', $this->manager->validate($owner, 'Past', ['expires' => $now - 1]));
    $unknown_group = ['route_groups' => ['jsonapi', 'nonexistent']];
    $this->assertArrayHasKey('route_groups', $this->manager->validate($owner, 'Groups', $unknown_group));
    $this->assertArrayHasKey('permissions', $this->manager->validate($owner, 'Perms', ['permissions' => ['administer users']]));
    $this->assertArrayHasKey('permissions', $this->manager->validate($owner, 'Perms', ['permissions' => ['not a permission']]));
    $bad_ips = ['allowed_ips' => ['203.0.113.0/24', 'example.test']];
    $this->assertArrayHasKey('allowed_ips', $this->manager->validate($owner, 'IPs', $bad_ips));

    // Names are unique per account, ignoring case; other accounts may reuse.
    $this->createPassword($owner, [], 'Acme CI');
    $this->assertArrayHasKey('label', $this->manager->validate($owner, 'acme ci'));
    $this->assertSame([], $this->manager->validate($this->createOwner(), 'Acme CI'));

    // A maximum lifetime forbids "never" and anything beyond it.
    $this->config('application_passwords.settings')->set('max_lifetime', 30 * 86400)->save();
    $this->assertArrayHasKey('expires', $this->manager->validate($owner, 'Forever'));
    $this->assertArrayHasKey('expires', $this->manager->validate($owner, 'Long', ['expires' => $now + 31 * 86400]));
    $this->assertSame([], $this->manager->validate($owner, 'Short', ['expires' => $now + 29 * 86400]));
    $this->config('application_passwords.settings')->set('max_lifetime', 0)->save();

    // The per-account maximum.
    $this->config('application_passwords.settings')->set('max_per_user', 2)->save();
    $this->createPassword($owner, [], 'Second');
    $this->assertArrayHasKey('', $this->manager->validate($owner, 'Third'));
    $this->expectException(\InvalidArgumentException::class);
    $this->createPassword($owner, [], 'Third');
  }

  /**
   * An expiry the database cannot store is refused, not left to the database.
   *
   * Core keeps timestamp fields in a signed 32-bit column on MySQL, MariaDB
   * and PostgreSQL, which ends on 19 January 2038. SQLite stores anything, so
   * only the validation can tell on every database.
   */
  public function testExpiryMustBeStorable(): void {
    $owner = $this->createOwner([], 'acme-ci');
    $last_second = 2147483647;

    $errors = $this->manager->validate($owner, 'Far future', ['expires' => $last_second + 1]);
    $this->assertArrayHasKey('expires', $errors);
    $this->assertStringContainsString('2038', (string) $errors['expires']);
    $this->assertArrayHasKey('expires', $this->manager->validate($owner, 'Year 2100', ['expires' => 4102444800]));

    // The last second that fits is accepted and comes back as it was stored.
    $this->assertSame([], $this->manager->validate($owner, 'Last second', ['expires' => $last_second]));
    $created = $this->createPassword($owner, ['expires' => $last_second], 'Last second')->applicationPassword;
    $stored = $this->container->get('entity_type.manager')->getStorage('application_password')->loadUnchanged((int) $created->id());
    $this->assertInstanceOf(ApplicationPasswordInterface::class, $stored);
    $this->assertSame($last_second, $stored->getExpiry());

    try {
      $this->createPassword($owner, ['expires' => $last_second + 1], 'Far future');
      $this->fail('A password whose expiry cannot be stored was created.');
    }
    catch (\InvalidArgumentException $exception) {
      $this->assertStringContainsString('2038', $exception->getMessage());
    }
    $this->assertSame(1, $this->manager->countForUser((int) $owner->id()));
  }

  /**
   * Blocked accounts cannot get new passwords.
   */
  public function testValidationRejectsBlockedOwner(): void {
    $owner = $this->createOwner();
    $owner->block()->save();
    $this->assertArrayHasKey('', $this->manager->validate($owner, 'Acme'));
  }

  /**
   * Lookups fail closed on anything but the exact password.
   */
  public function testFindByToken(): void {
    $owner = $this->createOwner();
    $token = $this->createPassword($owner)->getPassword();
    $selector = substr($token, 4, Token::SELECTOR_LENGTH);

    // Same selector, different secret, valid checksum.
    $forged = 'dap_' . $selector . str_repeat('Z', Token::SECRET_LENGTH);
    $forged .= Token::checksum($forged);
    $this->assertNotNull(Token::parse($forged));
    $this->assertNull($this->manager->findByToken($forged));

    $unknown = Token::generate()->toString();
    $this->assertNull($this->manager->findByToken($unknown));
    $this->assertNull($this->manager->findByToken('correct horse battery staple'));
    $this->assertNull($this->manager->findByToken(''));

    // Selectors are case-sensitive.
    $swapped = strtoupper($selector) === $selector ? strtolower($selector) : strtoupper($selector);
    $this->assertNull($this->manager->findBySelector($swapped));
    $this->assertNotNull($this->manager->findBySelector($selector));
    $this->assertNull($this->manager->findBySelector('short'));
  }

  /**
   * Use is recorded at most once per interval, with or without the IP.
   */
  public function testRecordUse(): void {
    $owner = $this->createOwner();
    $entity = $this->createPassword($owner)->applicationPassword;
    $storage = $this->container->get('entity_type.manager')->getStorage('application_password');
    $time = $this->container->get('datetime.time');

    $reload = static function (int|string|null $id) use ($storage): ApplicationPasswordInterface {
      $entity = $storage->load((int) $id);
      assert($entity instanceof ApplicationPasswordInterface);
      return $entity;
    };

    $this->manager->recordUse($entity, '203.0.113.10');
    $entity = $reload($entity->id());
    $first = $entity->getLastUsedTime();
    $this->assertSame($time->getCurrentTime(), $first);
    $this->assertSame('203.0.113.10', $entity->getLastUsedIp());

    // Within the interval nothing is written, even from another address.
    AdjustableTime::$offset = 30;
    $this->manager->recordUse($entity, '198.51.100.20');
    $entity = $reload($entity->id());
    $this->assertSame($first, $entity->getLastUsedTime());
    $this->assertSame('203.0.113.10', $entity->getLastUsedIp());

    AdjustableTime::$offset = 61;
    $this->manager->recordUse($entity, '198.51.100.20');
    $entity = $reload($entity->id());
    $this->assertSame($time->getCurrentTime(), $entity->getLastUsedTime());
    $this->assertSame('198.51.100.20', $entity->getLastUsedIp());

    // With IP retention off, the address is never stored.
    $this->config('application_passwords.settings')->set('ip_retention', 0)->save();
    AdjustableTime::$offset = 200;
    $this->manager->recordUse($entity, '192.0.2.99');
    $entity = $reload($entity->id());
    $this->assertSame($time->getCurrentTime(), $entity->getLastUsedTime());
    $this->assertNull($entity->getLastUsedIp());
  }

  /**
   * Creating and revoking dispatch events with reasons and no secret.
   */
  public function testEvents(): void {
    // An object, so each assertion reads what the listeners recorded since.
    /** @var \ArrayObject<int, string> $events */
    $events = new \ArrayObject();
    $dispatcher = $this->container->get('event_dispatcher');
    $dispatcher->addListener(ApplicationPasswordEvents::CREATED, function (ApplicationPasswordCreatedEvent $event) use ($events): void {
      $events[] = 'created:' . $event->getApplicationPassword()->id();
    });
    $dispatcher->addListener(ApplicationPasswordEvents::REVOKED, function (ApplicationPasswordRevokedEvent $event) use ($events): void {
      $events[] = 'revoked:' . $event->getApplicationPassword()->id() . ':' . $event->getReason();
    });

    $owner = $this->createOwner();
    $other = $this->createOwner();
    $first = $this->createPassword($owner, [], 'One')->applicationPassword;
    $second = $this->createPassword($owner, [], 'Two')->applicationPassword;
    $kept = $this->createPassword($other, [], 'Other')->applicationPassword;

    $this->manager->revoke($first, ApplicationPasswordEvents::REASON_OWNER);
    $this->assertSame(1, $this->manager->revokeAllForUser((int) $owner->id(), ApplicationPasswordEvents::REASON_ADMINISTRATOR));
    $this->assertSame(0, $this->manager->countForUser((int) $owner->id()));
    $this->assertSame(1, $this->manager->countForUser((int) $other->id()));

    $this->assertSame([
      'created:' . $first->id(),
      'created:' . $second->id(),
      'created:' . $kept->id(),
      'revoked:' . $first->id() . ':' . ApplicationPasswordEvents::REASON_OWNER,
      'revoked:' . $second->id() . ':' . ApplicationPasswordEvents::REASON_ADMINISTRATOR,
    ], $events->getArrayCopy());

    // Deleting through the entity API is still a revocation.
    $kept->delete();
    $recorded = $events->getArrayCopy();
    $this->assertSame('revoked:' . $kept->id() . ':' . ApplicationPasswordEvents::REASON_DELETED, end($recorded));
  }

  /**
   * Log messages identify passwords by ID only.
   */
  public function testLogsCarryNoPersonalData(): void {
    $logger = new CollectingLogger();
    $this->container->get('logger.factory')->addLogger($logger, RfcLogLevel::DEBUG);

    $owner = $this->createOwner([], 'northwind-person');
    $new = $this->createPassword($owner, [], 'Laptop of Pat Example');
    $this->manager->revoke($new->applicationPassword, ApplicationPasswordEvents::REASON_OWNER);

    $this->assertNotEmpty($logger->messages);
    $log = implode("\n", $logger->messages);
    foreach (['northwind-person', 'example.test', 'Pat Example', $new->getPassword()] as $personal) {
      $this->assertStringNotContainsString($personal, $log);
    }
    $this->assertStringContainsString('Application password ' . $new->applicationPassword->id() . ' revoked: owner.', $log);
  }

  /**
   * A creator acting for someone else can never grant more than they hold.
   */
  public function testCreateForAnotherAccount(): void {
    $this->config('system.mail')->set('interface.default', 'test_mail_collector')->save();
    $owner = $this->createOwner(['access content', 'access site reports'], 'acme-service');
    $creator = $this->createUser(['create application passwords for other accounts', 'access content'], 'acme-support');
    $plain = $this->createUser(['access content'], 'acme-plain');

    // Without the permission, only one's own account.
    $this->assertArrayHasKey('', $this->manager->validate($owner, 'Sync', [], $plain));

    // Permissions and roles beyond the creator's are refused.
    $errors = $this->manager->validate($owner, 'Sync', ['permissions' => ['access site reports']], $creator);
    $this->assertArrayHasKey('permissions', $errors);
    $owner_role = $owner->getRoles(TRUE)[0];
    $this->assertArrayHasKey('roles', $this->manager->validate($owner, 'Sync', ['roles' => [$owner_role]], $creator));
    $this->assertSame([], $this->manager->getGrantableRoles($owner, $creator));
    $this->assertSame(['access content'], array_keys($this->manager->getGrantablePermissions($owner, $creator)));

    // "All permissions" becomes the explicit list both hold now.
    $created = $this->manager->create($owner, 'Sync', [], $creator)->applicationPassword;
    $this->assertSame(['access content'], $created->getScopedPermissions());
    $this->assertSame((int) $creator->id(), $created->getCreatorId());
    $this->assertSame((int) $creator->id(), (int) $created->getCreator()?->id());

    // The owner is told, without the secret.
    $mails = $this->container->get('state')->get('system.test_mail_collector', []);
    $this->assertCount(1, $mails);
    $mail = end($mails);
    $this->assertSame('acme-service@example.test', $mail['to']);
    $this->assertStringContainsString('acme-support created the application password "Sync"', (string) $mail['body']);
    $this->assertStringContainsString($created->getDisplayIdentifier(), (string) $mail['body']);

    // Self-created and silenced passwords send nothing.
    $this->manager->create($owner, 'Own', [], $owner);
    $this->manager->create($owner, 'Quiet', ['notify' => FALSE], $creator);
    $this->config('application_passwords.settings')->set('notify_owner', FALSE)->save();
    $this->manager->create($owner, 'Silent', [], $creator);
    $this->assertCount(1, $this->container->get('state')->get('system.test_mail_collector', []));

    // From the command line (no creator): not capped, recorded as such.
    $cli = $this->manager->create($owner, 'Deploy', ['notify' => FALSE])->applicationPassword;
    $this->assertSame([], $cli->getScopedPermissions());
    $this->assertNull($cli->getCreatorId());
  }

  /**
   * Minting for the super user is capped at the creator's own permissions.
   */
  public function testCannotMintSuperUserAccess(): void {
    $root = $this->container->get('entity_type.manager')->getStorage('user')->load(1);
    $this->assertInstanceOf(UserInterface::class, $root);
    $creator = $this->createUser(['create application passwords for other accounts', 'access content'], 'acme-support');
    $created = $this->manager->create($root, 'Root sync', ['notify' => FALSE], $creator)->applicationPassword;
    $this->assertEqualsCanonicalizing(['access content', 'create application passwords for other accounts'], $created->getScopedPermissions());
    $this->assertNotContains('administer site configuration', $created->getScopedPermissions());
  }

  /**
   * Expired passwords free their name and their place under the limit.
   */
  public function testExpiredPasswordsDoNotCount(): void {
    $this->config('application_passwords.settings')->set('max_per_user', 2)->save();
    $owner = $this->createOwner([], 'acme-deploy');
    $now = $this->container->get('datetime.time')->getCurrentTime();
    $this->createPassword($owner, ['expires' => $now + 60], 'Deploy pipeline');
    $this->createPassword($owner, ['expires' => $now + 60], 'Second');
    $this->assertArrayHasKey('label', $this->manager->validate($owner, 'Deploy pipeline'));
    $this->assertArrayHasKey('', $this->manager->validate($owner, 'Third'));

    AdjustableTime::$offset = 120;
    $this->assertSame(0, $this->manager->countActiveForUser((int) $owner->id()));
    $this->assertSame(2, $this->manager->countForUser((int) $owner->id()), 'Still listed until cron.');
    $this->assertSame([], $this->manager->validate($owner, 'Deploy pipeline'));
    $this->createPassword($owner, [], 'Deploy pipeline');
    $this->createPassword($owner, [], 'Third');
    $this->assertArrayHasKey('', $this->manager->validate($owner, 'Fourth'));
  }

}
