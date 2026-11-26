<?php

declare(strict_types=1);

namespace Drupal\application_passwords_test;

use Drupal\Core\Session\AccessPolicyBase;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Session\CalculatedPermissionsItem;
use Drupal\Core\Session\RefinableCalculatedPermissionsInterface;

/**
 * Grants a permission in its own scope, as the Group module does in its.
 */
final class AcmeScopeAccessPolicy extends AccessPolicyBase {

  /**
   * The scope this policy calculates.
   */
  public const SCOPE = 'acme';

  /**
   * {@inheritdoc}
   */
  public function applies(string $scope): bool {
    return $scope === self::SCOPE;
  }

  /**
   * {@inheritdoc}
   */
  public function calculatePermissions(AccountInterface $account, string $scope): RefinableCalculatedPermissionsInterface {
    $calculated = parent::calculatePermissions($account, $scope);
    if ($account->isAuthenticated()) {
      $calculated->addItem(new CalculatedPermissionsItem(['edit acme widgets'], FALSE, self::SCOPE, self::SCOPE));
    }
    return $calculated->addCacheContexts(['user.roles']);
  }

}
