<?php

declare(strict_types=1);

namespace Drupal\application_passwords_test;

use Drupal\Core\Session\AccessPolicyBase;
use Drupal\Core\Session\AccessPolicyInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Session\CalculatedPermissionsItem;
use Drupal\Core\Session\RefinableCalculatedPermissionsInterface;

/**
 * Grants extra Drupal permissions to some accounts, as contrib policies do.
 *
 * It adds one permission while permissions are calculated and another while
 * they are altered, both to accounts whose name starts with "acme-granted".
 * Registered after application_passwords' own policy in module order.
 */
final class AcmeGrantAccessPolicy extends AccessPolicyBase {

  /**
   * Added in the calculate phase.
   */
  public const CALCULATED = 'administer users';

  /**
   * Added in the alter phase.
   */
  public const ALTERED = 'administer site configuration';

  /**
   * {@inheritdoc}
   */
  public function applies(string $scope): bool {
    return $scope === AccessPolicyInterface::SCOPE_DRUPAL;
  }

  /**
   * {@inheritdoc}
   */
  public function calculatePermissions(AccountInterface $account, string $scope): RefinableCalculatedPermissionsInterface {
    $calculated = parent::calculatePermissions($account, $scope);
    if ($this->isGranted($account)) {
      $calculated->addItem(new CalculatedPermissionsItem([self::CALCULATED]));
    }
    return $calculated;
  }

  /**
   * {@inheritdoc}
   */
  public function alterPermissions(AccountInterface $account, string $scope, RefinableCalculatedPermissionsInterface $calculated_permissions): void {
    if ($this->isGranted($account)) {
      $calculated_permissions->addItem(new CalculatedPermissionsItem([self::ALTERED]));
    }
  }

  /**
   * {@inheritdoc}
   */
  public function getPersistentCacheContexts(): array {
    return ['user'];
  }

  /**
   * Whether this policy grants the account anything.
   */
  protected function isGranted(AccountInterface $account): bool {
    return str_starts_with((string) $account->getAccountName(), 'acme-granted');
  }

}
