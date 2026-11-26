<?php

declare(strict_types=1);

namespace Drupal\application_passwords_test\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Session\AccountInterface;

/**
 * Hooks that stand in for contrib modules keyed on roles.
 */
final class TestHooks {

  /**
   * Implements hook_node_grants().
   *
   * Like content_access: one grant per role the account has.
   *
   * @return array<string, int[]>
   *   Grant IDs by realm.
   */
  #[Hook('node_grants')]
  public function nodeGrants(AccountInterface $account, string $operation): array {
    return ['acme_role' => array_map('crc32', $account->getRoles())];
  }

}
