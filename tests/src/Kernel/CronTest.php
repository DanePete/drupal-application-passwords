<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\Event\ApplicationPasswordRevokedEvent;
use Drupal\application_passwords\Hook\ApplicationPasswordsHooks;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Cache\Cache;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the retention purges cron runs.
 */
#[CoversClass(ApplicationPasswordsHooks::class)]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class CronTest extends ApplicationPasswordsKernelTestBase {

  /**
   * Last-used IPs are erased after the retention period.
   */
  public function testIpRetention(): void {
    $owner = $this->createOwner();
    $now = $this->container->get('datetime.time')->getCurrentTime();
    $old = $this->insertPassword($owner, ['last_used' => $now - 40 * 86400, 'last_used_ip' => '203.0.113.1']);
    $recent = $this->insertPassword($owner, ['last_used' => $now - 86400, 'last_used_ip' => '203.0.113.2']);

    $this->container->get('cron')->run();
    $this->assertNull($this->reload($old)->getLastUsedIp());
    $this->assertSame('203.0.113.2', $this->reload($recent)->getLastUsedIp());
    $this->assertSame($now - 40 * 86400, $this->reload($old)->getLastUsedTime(), 'The time is kept.');

    // Turning IP recording off erases every stored address.
    $this->config('application_passwords.settings')->set('ip_retention', 0)->save();
    $this->container->get('cron')->run();
    $this->assertNull($this->reload($recent)->getLastUsedIp());
  }

  /**
   * Erasing an IP also erases it from cached lists of passwords.
   *
   * Cron erases the addresses with one query, behind the entity API. A list
   * of passwords rendered before (the owner's tab, the overview) is cached by
   * its cache tags, and would keep showing the erased address, long past the
   * retention period, unless cron invalidates them.
   */
  public function testIpErasureReachesCachedLists(): void {
    $owner = $this->createOwner();
    $now = $this->container->get('datetime.time')->getCurrentTime();
    $old = $this->insertPassword($owner, ['last_used' => $now - 40 * 86400, 'last_used_ip' => '203.0.113.1']);

    // What a list renders for this password, cached by the password's own
    // cache tags, as a table row or a Views row is.
    $render_cache = $this->container->get('cache.render');
    $render_cache->set('acme_list', 'from 203.0.113.1', Cache::PERMANENT, $this->reload($old)->getCacheTags());
    $this->assertNotFalse($render_cache->get('acme_list'));

    $this->container->get('cron')->run();
    $this->assertNull($this->reload($old)->getLastUsedIp());
    $this->assertFalse($render_cache->get('acme_list'), 'A cached list showing the erased address is invalidated.');
  }

  /**
   * Expired passwords are deleted after the retention period, in batches.
   */
  public function testExpiredPurge(): void {
    $reasons = [];
    $this->container->get('event_dispatcher')->addListener(ApplicationPasswordEvents::REVOKED, function (ApplicationPasswordRevokedEvent $event) use (&$reasons): void {
      $reasons[] = $event->getReason();
    });
    $owner = $this->createOwner();
    $now = $this->container->get('datetime.time')->getCurrentTime();

    $long_expired = [];
    for ($i = 0; $i < 105; $i++) {
      $long_expired[] = $this->insertPassword($owner, ['expires' => $now - 40 * 86400 - $i]);
    }
    $recently_expired = $this->insertPassword($owner, ['expires' => $now - 86400]);
    $active = $this->insertPassword($owner, ['expires' => $now + 86400]);
    $never = $this->insertPassword($owner, []);

    $this->container->get('cron')->run();
    $this->assertSame(8, $this->manager->countForUser((int) $owner->id()), 'At most 100 deleted per run.');
    $this->container->get('cron')->run();
    $this->assertSame(3, $this->manager->countForUser((int) $owner->id()));

    $storage = $this->container->get('entity_type.manager')->getStorage('application_password');
    $this->assertNull($storage->load($long_expired[0]));
    $this->assertNotNull($storage->load($recently_expired));
    $this->assertNotNull($storage->load($active));
    $this->assertNotNull($storage->load($never));
    $this->assertCount(105, $reasons);
    $this->assertSame([ApplicationPasswordEvents::REASON_EXPIRED], array_values(array_unique($reasons)));
  }

  /**
   * Creates a password row directly, bypassing the per-user limit.
   *
   * @param \Drupal\user\UserInterface $owner
   *   The owner.
   * @param array<string, mixed> $values
   *   Field values.
   *
   * @return int
   *   The entity ID.
   */
  protected function insertPassword(UserInterface $owner, array $values): int {
    $token = Token::generate();
    $entity = $this->container->get('entity_type.manager')->getStorage('application_password')->create($values + [
      'uid' => $owner->id(),
      'label' => 'Acme ' . $token->selector,
      'selector' => $token->selector,
      'secret_hash' => $token->hash(),
    ]);
    $entity->save();
    return (int) $entity->id();
  }

  /**
   * Loads a password without caches.
   */
  protected function reload(int $id): ApplicationPasswordInterface {
    $entity = $this->container->get('entity_type.manager')->getStorage('application_password')->loadUnchanged($id);
    $this->assertInstanceOf(ApplicationPasswordInterface::class, $entity);
    return $entity;
  }

}
