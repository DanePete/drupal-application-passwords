<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\media\Entity\Media;
use Drupal\media\MediaInterface;
use Drupal\Tests\media\Traits\MediaTypeCreationTrait;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests that a request made with a password is recognized as its owner.
 *
 * Core compares user IDs strictly in places: Media's "own" permissions,
 * workspace ownership, references to one's own new files. Its own sessions
 * and user entities carry the ID as the database returns it, a string, so
 * the account a password authenticates must carry it the same way. As an
 * integer it never matched, and "edit own" and "delete own" permissions were
 * refused under a password although the same account's session had them.
 */
#[CoversClass(ApplicationPasswordAuth::class)]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class OwnershipTest extends ApplicationPasswordsKernelTestBase {

  use MediaTypeCreationTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'field',
    'file',
    'image',
    'media',
    'media_test_source',
    'application_passwords',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('file');
    $this->installSchema('file', ['file_usage']);
    $this->installEntitySchema('media');
    $this->installConfig(['field', 'image', 'file', 'media']);
  }

  /**
   * The account has the owner's ID exactly as core's own accounts have it.
   */
  public function testAccountIdMatchesTheOwnerEntity(): void {
    $owner = $this->createOwner([], 'acme-editor');
    $token = $this->createPassword($owner)->getPassword();
    $account = $this->authenticate($this->apiRequest($token, 'acme-editor'));
    $this->assertNotNull($account);
    $this->assertSame($this->reloadUser($owner)->id(), $account->id());
    $this->assertSame($account->id(), $this->container->get('current_user')->id());
  }

  /**
   * Permissions for one's own media, which core checks strictly, are kept.
   */
  public function testOwnMediaPermissions(): void {
    $this->createMediaType('test', ['id' => 'acme_clip']);
    $permissions = [
      'view own unpublished media',
      'edit own acme_clip media',
      'delete own acme_clip media',
    ];
    $owner = $this->createOwner($permissions, 'acme-editor');
    $stranger = $this->createOwner($permissions, 'northwind-editor');
    $own = $this->createUnpublishedMedia($owner, 'Acme clip');
    $theirs = $this->createUnpublishedMedia($stranger, 'Northwind clip');
    $handler = $this->container->get('entity_type.manager')->getAccessControlHandler('media');
    $operations = ['view', 'update', 'delete'];

    // What the account may do as itself, the baseline.
    foreach ($operations as $operation) {
      $this->assertTrue($own->access($operation, $owner), "The owner may $operation its own media.");
      $this->assertFalse($theirs->access($operation, $owner), "The owner may not $operation another account's media.");
    }

    // The same through an application password, limited or not.
    $tokens = [
      'unlimited' => $this->createPassword($owner, [], 'Unlimited')->getPassword(),
      'limited' => $this->createPassword($owner, ['permissions' => $permissions], 'Limited')->getPassword(),
    ];
    foreach ($tokens as $kind => $token) {
      $account = $this->authenticate($this->apiRequest($token, 'acme-editor'));
      $this->assertNotNull($account);
      $handler->resetCache();
      foreach ($operations as $operation) {
        $this->assertTrue($own->access($operation, $account), "An $kind password may $operation its owner's media.");
        $this->assertFalse($theirs->access($operation, $account), "An $kind password may not $operation another account's media.");
      }
    }
  }

  /**
   * Creates an unpublished media item and returns it as storage loads it.
   */
  protected function createUnpublishedMedia(UserInterface $owner, string $name): MediaInterface {
    $media = Media::create([
      'bundle' => 'acme_clip',
      'name' => $name,
      'uid' => $owner->id(),
      'status' => 0,
      'field_media_test' => $name,
    ]);
    $media->save();
    $loaded = $this->container->get('entity_type.manager')->getStorage('media')->loadUnchanged((int) $media->id());
    $this->assertInstanceOf(MediaInterface::class, $loaded);
    return $loaded;
  }

  /**
   * Returns an account as storage loads it.
   */
  protected function reloadUser(UserInterface $user): UserInterface {
    $loaded = $this->container->get('entity_type.manager')->getStorage('user')->loadUnchanged((int) $user->id());
    $this->assertInstanceOf(UserInterface::class, $loaded);
    return $loaded;
  }

}
