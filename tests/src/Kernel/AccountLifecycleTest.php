<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\Event\ApplicationPasswordRevokedEvent;
use Drupal\application_passwords\Hook\ApplicationPasswordsHooks;
use Drupal\application_passwords\Password\RehashTrackingPassword;
use Drupal\user\Entity\User;
use Drupal\user\UserAuthenticationInterface;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests revocation when an account's password, status or existence changes.
 */
#[CoversClass(ApplicationPasswordsHooks::class)]
#[CoversClass(RehashTrackingPassword::class)]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class AccountLifecycleTest extends ApplicationPasswordsKernelTestBase {

  /**
   * Revocation reasons seen.
   *
   * @var string[]
   */
  protected array $reasons = [];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->container->get('event_dispatcher')->addListener(ApplicationPasswordEvents::REVOKED, function (ApplicationPasswordRevokedEvent $event): void {
      $this->reasons[] = $event->getReason();
    });
  }

  /**
   * A password change revokes every password of that account only.
   */
  public function testPasswordChangeRevokes(): void {
    $owner = $this->createOwner([], 'acme-dev');
    $other = $this->createOwner([], 'northwind-dev');
    $this->createPassword($owner, [], 'One');
    $this->createPassword($owner, [], 'Two');
    $this->createPassword($other, [], 'Other');

    $owner->setPassword('a brand new passphrase')->save();
    $this->assertSame(0, $this->manager->countForUser((int) $owner->id()));
    $this->assertSame(1, $this->manager->countForUser((int) $other->id()));
    $this->assertSame(array_fill(0, 2, ApplicationPasswordEvents::REASON_PASSWORD_CHANGED), $this->reasons);

    // Saving with no password change touches nothing.
    $other->setEmail('changed@example.test')->save();
    $this->assertSame(1, $this->manager->countForUser((int) $other->id()));
  }

  /**
   * The behavior can be switched off.
   */
  public function testPasswordChangeKeepsWhenDisabled(): void {
    $this->config('application_passwords.settings')->set('revoke_on_password_change', FALSE)->save();
    $owner = $this->createOwner([], 'acme-dev');
    $this->createPassword($owner);
    $owner->setPassword('a brand new passphrase')->save();
    $this->assertSame(1, $this->manager->countForUser((int) $owner->id()));
  }

  /**
   * A login that rehashes an out-of-date hash is not a password change.
   *
   * Tests use bcrypt cost 4; a stored cost-5 hash needs rehashing on login,
   * exactly as every pre-PHP-8.4 hash does on a real site after upgrading.
   */
  public function testLoginRehashDoesNotRevoke(): void {
    $owner = $this->createOwner([], 'acme-dev');
    $old_hash = password_hash('acme-passphrase', PASSWORD_BCRYPT, ['cost' => 5]);
    $owner->setPassword($old_hash);
    $owner->get('pass')->pre_hashed = TRUE;
    $owner->save();
    $this->createPassword($owner);
    $this->assertTrue($this->container->get('password')->needsRehash($old_hash));

    $owner = $this->reloadUser($owner);
    $this->assertTrue($this->userAuth()->authenticateAccount($owner, 'acme-passphrase'));
    $this->assertNotSame($old_hash, $this->reloadUser($owner)->getPassword(), 'Core rehashed the password.');
    $this->assertSame(1, $this->manager->countForUser((int) $owner->id()), 'The rehash revoked nothing.');
    $this->assertSame([], $this->reasons);
  }

  /**
   * A real change straight after a rehash-triggering login still revokes.
   */
  public function testChangeAfterLoginRevokes(): void {
    $owner = $this->createOwner([], 'acme-dev');
    $owner->setPassword(password_hash('acme-passphrase', PASSWORD_BCRYPT, ['cost' => 5]));
    $owner->get('pass')->pre_hashed = TRUE;
    $owner->save();
    $this->createPassword($owner);

    $owner = $this->reloadUser($owner);
    $this->assertTrue($this->userAuth()->authenticateAccount($owner, 'acme-passphrase'));
    $owner = $this->reloadUser($owner);
    $owner->setPassword('a different passphrase')->save();
    $this->assertSame(0, $this->manager->countForUser((int) $owner->id()));
    $this->assertSame([ApplicationPasswordEvents::REASON_PASSWORD_CHANGED], $this->reasons);
  }

  /**
   * Blocking revokes; unblocking does not bring anything back.
   */
  public function testBlockRevokes(): void {
    $owner = $this->createOwner([], 'acme-dev');
    $this->createPassword($owner);
    $owner->block()->save();
    $this->assertSame(0, $this->manager->countForUser((int) $owner->id()));
    $this->assertSame([ApplicationPasswordEvents::REASON_ACCOUNT_BLOCKED], $this->reasons);

    $owner->activate()->save();
    $this->assertSame(0, $this->manager->countForUser((int) $owner->id()));
  }

  /**
   * Deleting the account deletes its passwords.
   */
  public function testDeleteRevokes(): void {
    $owner = $this->createOwner([], 'acme-dev');
    $this->createPassword($owner, [], 'One');
    $this->createPassword($owner, [], 'Two');
    $uid = (int) $owner->id();
    $owner->delete();
    $this->assertSame(0, $this->manager->countForUser($uid));
    $this->assertSame(array_fill(0, 2, ApplicationPasswordEvents::REASON_ACCOUNT_DELETED), $this->reasons);
  }

  /**
   * Blocking or deleting a creator revokes what they made for others.
   */
  public function testCreatorRemovalRevokes(): void {
    $service = $this->createOwner(['access content'], 'acme-service');
    $mine = $this->createPassword($service, ['notify' => FALSE], 'Own')->applicationPassword;
    foreach (['block', 'delete'] as $action) {
      $creator = $this->createOwner(['create application passwords for other accounts', 'access content'], "acme-support-$action");
      $made = $this->manager->create($service, "Made by $action", ['notify' => FALSE], $creator)->applicationPassword;
      $this->createPassword($creator, [], 'Creator own');
      $this->reasons = [];

      if ($action === 'block') {
        $creator->block()->save();
      }
      else {
        $creator->delete();
      }
      $storage = $this->container->get('entity_type.manager')->getStorage('application_password');
      $storage->resetCache();
      $this->assertNull($storage->load((int) $made->id()), "Revoked when the creator is {$action}ed.");
      $this->assertContains(ApplicationPasswordEvents::REASON_CREATOR_REMOVED, $this->reasons);
      $this->assertNotNull($storage->load((int) $mine->id()), "The owner's own password survives.");
    }
  }

  /**
   * An account that reuses a removed account's user ID is not that account.
   *
   * Rows removed behind the entity API (a direct delete, a migration rolled
   * back and run again) skip the hooks that revoke passwords. A new account
   * given the same user ID must not bring those passwords back, whether the
   * removed account was the creator or the owner.
   */
  public function testReusedUserIdIsAnotherAccount(): void {
    $owner = $this->createOwner(['access content'], 'acme-service');
    $creator = $this->createOwner(['create application passwords for other accounts', 'access content'], 'acme-support');
    $made = $this->manager->create($owner, 'Made by support', ['notify' => FALSE], $creator);
    $own = $this->createPassword($owner, [], 'Own');
    $storage = $this->container->get('entity_type.manager')->getStorage('application_password');
    $this->assertNotNull($this->authenticate($this->apiRequest($made->getPassword(), NULL)));

    // Every request compares UUIDs, so even an account swapped in with no
    // hooks at all (only the UUID differs here) is refused, as creator...
    $this->replaceUuidBehindEntityApi((int) $creator->id());
    $request = $this->apiRequest($made->getPassword(), NULL);
    $this->assertNull($this->authenticate($request), 'Not the creator it was made by.');
    $this->assertSame('The account that created this application password can no longer grant it.', $this->getRefusal($request)?->getMessage());
    $this->assertNotNull($this->authenticate($this->apiRequest($own->getPassword(), NULL)), "The owner's own password is unaffected.");

    // ... and as owner.
    $this->replaceUuidBehindEntityApi((int) $owner->id());
    $request = $this->apiRequest($own->getPassword(), NULL);
    $this->assertNull($this->authenticate($request), 'Not the owner it was made for.');
    $this->assertSame('The account that owns this application password cannot use it.', $this->getRefusal($request)?->getMessage());

    // A new account created with a removed account's ID, through the entity
    // API, gets none of the passwords: they are revoked as it is created.
    $holder = $this->createOwner(['access content'], 'acme-holder');
    $helper = $this->createOwner(['create application passwords for other accounts', 'access content'], 'acme-helper');
    $for_holder = $this->manager->create($holder, 'For holder', ['notify' => FALSE], $helper);
    $holders_own = $this->createPassword($holder, [], 'Holder own');
    $helper_id = (int) $helper->id();
    $this->removeBehindEntityApi($helper_id);
    $this->recreateWithId($helper_id, 'acme-newcomer', [
      'create application passwords for other accounts',
      'access content',
      'use application passwords',
    ]);
    $storage->resetCache();
    $this->assertNull($storage->load((int) $for_holder->applicationPassword->id()), 'Revoked when the creator ID was reused.');
    $this->assertNotNull($storage->load((int) $holders_own->applicationPassword->id()));
    $holder_id = (int) $holder->id();
    $this->removeBehindEntityApi($holder_id);
    $this->recreateWithId($holder_id, 'acme-other', ['access content', 'use application passwords']);
    $storage->resetCache();
    $this->assertNull($storage->load((int) $holders_own->applicationPassword->id()), 'Revoked when the owner ID was reused.');
    $this->assertSame([], $this->manager->loadForUser($holder_id), 'Nothing is listed on the new account.');
  }

  /**
   * Gives an account a new UUID directly, as if it were another account.
   */
  protected function replaceUuidBehindEntityApi(int $uid): void {
    $this->container->get('database')->update('users')
      ->fields(['uuid' => $this->container->get('uuid')->generate()])
      ->condition('uid', $uid)
      ->execute();
    $this->container->get('entity_type.manager')->getStorage('user')->resetCache([$uid]);
  }

  /**
   * Deletes an account's rows directly, as a migration rollback might.
   */
  protected function removeBehindEntityApi(int $uid): void {
    $database = $this->container->get('database');
    $database->delete('users')->condition('uid', $uid)->execute();
    $database->delete('users_field_data')->condition('uid', $uid)->execute();
    $database->delete('user__roles')->condition('entity_id', $uid)->execute();
    $this->container->get('entity_type.manager')->getStorage('user')->resetCache([$uid]);
  }

  /**
   * Creates a new account with a given user ID and permissions.
   *
   * @param int $uid
   *   The user ID to reuse.
   * @param string $name
   *   The account name.
   * @param string[] $permissions
   *   Permissions, granted through a new role.
   */
  protected function recreateWithId(int $uid, string $name, array $permissions): void {
    $role = $this->createRole($permissions);
    $account = User::create([
      'uid' => $uid,
      'name' => $name,
      'mail' => $name . '@example.test',
      'status' => 1,
      'roles' => [$role],
    ]);
    $account->enforceIsNew();
    $account->save();
  }

  /**
   * Returns core's user authentication service.
   *
   * Typed by hand: PHPStan's service map on Drupal 11 includes a core test
   * decorator that lacks authenticateAccount(), and on Drupal 12 it does not,
   * so an instanceof check is needed on one and always true on the other.
   */
  protected function userAuth(): UserAuthenticationInterface {
    /** @var \Drupal\user\UserAuthenticationInterface $auth */
    $auth = $this->container->get('user.auth');
    return $auth;
  }

  /**
   * Reloads an account from storage.
   */
  protected function reloadUser(UserInterface $user): UserInterface {
    $reloaded = $this->container->get('entity_type.manager')->getStorage('user')->loadUnchanged((int) $user->id());
    $this->assertInstanceOf(UserInterface::class, $reloaded);
    return $reloaded;
  }

}
