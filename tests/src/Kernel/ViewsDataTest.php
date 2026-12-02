<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\ApplicationPasswordViewsData;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests that Views can report on passwords but never on their hashes.
 */
#[CoversClass(ApplicationPasswordViewsData::class)]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class ViewsDataTest extends ApplicationPasswordsKernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'views', 'application_passwords'];

  /**
   * The secret hash is offered to no view, by any table or handler.
   */
  public function testSecretHashIsNotOffered(): void {
    $data = $this->container->get('views.views_data')->getAll();
    $this->assertArrayHasKey('application_password', $data);
    foreach (['label', 'selector', 'uid', 'created', 'expires', 'last_used'] as $field) {
      $this->assertArrayHasKey($field, $data['application_password'], "Views can report on $field.");
    }

    $mentions = [];
    array_walk_recursive($data, static function (mixed $value, int|string $key) use (&$mentions): void {
      if (str_contains((string) $key, 'secret_hash') || (is_string($value) && str_contains($value, 'secret_hash'))) {
        $mentions[] = $key . ' => ' . (is_string($value) ? $value : get_debug_type($value));
      }
    });
    foreach ($data as $table => $fields) {
      if (isset($fields['secret_hash'])) {
        $mentions[] = "$table.secret_hash";
      }
    }
    $this->assertSame([], $mentions);
  }

}
