<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\ApplicationPasswordAccessControlHandler;
use Drupal\application_passwords\Hook\ApplicationPasswordsHooks;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * Tests entity access, field access and the account-takeover guard.
 */
#[CoversClass(ApplicationPasswordAccessControlHandler::class)]
#[CoversClass(ApplicationPasswordsHooks::class)]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class AccessTest extends ApplicationPasswordsKernelTestBase {

  /**
   * Owners manage their own, administrators everyone's, nobody edits.
   */
  public function testEntityAccess(): void {
    $owner = $this->createOwner([], 'acme-dev');
    $stranger = $this->createOwner([], 'northwind-dev');
    $no_permission = $this->createUser([], 'acme-guest');
    $admin = $this->createUser(['revoke any application password'], 'acme-admin');
    $creator = $this->createUser(['create application passwords for other accounts'], 'acme-creator');
    $settings_admin = $this->createUser(['administer application passwords'], 'acme-settings');
    $password = $this->createPassword($owner)->applicationPassword;
    $handler = $this->container->get('entity_type.manager')->getAccessControlHandler('application_password');

    foreach (['view', 'delete'] as $operation) {
      $this->assertTrue($password->access($operation, $owner), "Owner may $operation.");
      $this->assertTrue($password->access($operation, $admin), "A revoker may $operation.");
      $this->assertFalse($password->access($operation, $stranger), "Another user may not $operation.");
      $this->assertFalse($password->access($operation, $creator), "Creating for others does not allow $operation.");
      $this->assertFalse($password->access($operation, $settings_admin), "Settings access does not allow $operation.");
    }
    foreach ([$owner, $admin, $stranger] as $account) {
      $this->assertFalse($password->access('update', $account), 'Nobody edits.');
    }
    $this->assertTrue($handler->createAccess(NULL, $owner));
    $this->assertTrue($handler->createAccess(NULL, $creator));
    $this->assertFalse($handler->createAccess(NULL, $admin), 'Revoking any does not allow creating.');
    $this->assertFalse($handler->createAccess(NULL, $no_permission));

    // The owner without the permission any more cannot manage it.
    $owner_without = $this->createUser([], 'acme-former');
    $this->assertFalse($handler->createAccess(NULL, $owner_without));

    // The secret hash is never viewable, even by administrators.
    $this->assertFalse($password->get('secret_hash')->access('view', $admin));
    $this->assertFalse($password->get('secret_hash')->access('edit', $admin));
    $this->assertTrue($password->get('label')->access('view', $admin));
  }

  /**
   * A request made with an application password manages none of them.
   */
  public function testNoManagementWithAnApplicationPassword(): void {
    $owner = $this->createOwner(['revoke any application password'], 'acme-admin');
    $new = $this->createPassword($owner);
    $other = $this->createPassword($owner, [], 'Other')->applicationPassword;
    $handler = $this->container->get('entity_type.manager')->getAccessControlHandler('application_password');

    $account = $this->authenticate($this->apiRequest($new->getPassword(), 'acme-admin'));
    $this->assertNotNull($account);
    $handler->resetCache();
    $this->assertFalse($other->access('view', $account));
    $this->assertFalse($other->access('delete', $account));
    $this->assertFalse($handler->createAccess(NULL, $account));
  }

  /**
   * An application password never changes an account password or email.
   */
  public function testPasswordAndEmailAreReadOnly(): void {
    $owner = $this->createOwner(['administer users'], 'acme-admin');
    $victim = $this->createOwner([], 'northwind-user');
    $token = $this->createPassword($owner)->getPassword();

    // With a session (no application password) the fields are editable.
    $this->container->get('current_user')->setAccount($owner);
    $this->makeMainRequest(Request::create('https://example.test/'));
    foreach (['pass', 'mail', 'name'] as $field) {
      $this->assertTrue($owner->get($field)->access('edit', $owner), "$field editable with a session.");
      $this->assertTrue($victim->get($field)->access('edit', $owner), "$field of another account editable by an administrator.");
    }

    $account = $this->authenticate($this->apiRequest($token, 'acme-admin'));
    $this->assertNotNull($account);
    $this->container->get('entity_type.manager')->getAccessControlHandler('user')->resetCache();
    foreach (['pass', 'mail'] as $field) {
      $this->assertFalse($owner->get($field)->access('edit', $account), "Own $field is read-only.");
      $this->assertFalse($victim->get($field)->access('edit', $account), "Another account's $field is read-only.");
    }
    $this->assertTrue($owner->get('name')->access('edit', $account), 'Other fields follow normal rules.');
  }

  /**
   * An application password can never delete or cancel an account.
   */
  public function testNoAccountDeletion(): void {
    $owner = $this->createOwner(['cancel account', 'administer users'], 'acme-admin');
    $other = $this->createOwner([], 'northwind-user');
    $token = $this->createPassword($owner)->getPassword();
    $handler = $this->container->get('entity_type.manager')->getAccessControlHandler('user');

    $this->container->get('current_user')->setAccount($owner);
    $this->makeMainRequest(Request::create('https://example.test/'));
    $this->assertTrue($owner->access('delete', $owner), 'With a session, the owner may cancel the account.');
    $this->assertTrue($other->access('delete', $owner));

    $account = $this->authenticate($this->apiRequest($token, 'acme-admin'));
    $this->assertNotNull($account);
    $handler->resetCache();
    $this->assertFalse($owner->access('delete', $account));
    $this->assertFalse($other->access('delete', $account));
    $this->assertTrue($other->access('view', $account), 'Other operations follow normal rules.');
  }

}
