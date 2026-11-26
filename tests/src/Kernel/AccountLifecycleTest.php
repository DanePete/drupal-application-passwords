<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\Event\ApplicationPasswordRevokedEvent;
use Drupal\application_passwords\Hook\ApplicationPasswordsHooks;
use Drupal\application_passwords\Password\RehashTrackingPassword;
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
    $this->assertTrue($this->container->get('user.auth')->authenticateAccount($owner, 'acme-passphrase'));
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
    $this->assertTrue($this->container->get('user.auth')->authenticateAccount($owner, 'acme-passphrase'));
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
      $this->assertNull($storage->load($made->id()), "Revoked when the creator is {$action}ed.");
      $this->assertContains(ApplicationPasswordEvents::REASON_CREATOR_REMOVED, $this->reasons);
      $this->assertNotNull($storage->load($mine->id()), "The owner's own password survives.");
    }
  }

  /**
   * Reloads an account from storage.
   */
  protected function reloadUser(UserInterface $user): UserInterface {
    $reloaded = $this->container->get('entity_type.manager')->getStorage('user')->loadUnchanged($user->id());
    $this->assertInstanceOf(UserInterface::class, $reloaded);
    return $reloaded;
  }

}
