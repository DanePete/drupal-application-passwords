<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Access;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Routing\Access\AccessInterface;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\user\UserInterface;
use Symfony\Component\Routing\Route;

/**
 * Access to the application password pages under a user account.
 *
 * The requirement's value names the operation:
 * - "view": the account itself with "use application passwords", or anyone
 *   who may revoke any password or create passwords for other accounts;
 * - "create": the account itself with "use application passwords", or
 *   anyone with "create application passwords for other accounts";
 * - "revoke": the account itself with "use application passwords", or
 *   anyone with "revoke any application password".
 *
 * On routes that also take an {application_password}, it must belong to
 * that {user}. Parameters are resolved from the route match rather than
 * typed arguments, so a route that does not upcast {user} gets a denial,
 * never a fatal error.
 */
final class UserApplicationPasswordsAccessCheck implements AccessInterface {

  /**
   * The permission that lets someone act on another account, per operation.
   */
  protected const OTHER_ACCOUNT_PERMISSIONS = [
    'view' => ['revoke any application password', 'create application passwords for other accounts'],
    'create' => ['create application passwords for other accounts'],
    'revoke' => ['revoke any application password'],
  ];

  /**
   * Constructs the access check.
   */
  public function __construct(
    protected EntityTypeManagerInterface $entityTypeManager,
  ) {}

  /**
   * Checks access.
   */
  public function access(Route $route, RouteMatchInterface $route_match, AccountInterface $account): AccessResultInterface {
    $operation = (string) $route->getRequirement('_application_passwords_user_access');
    if (!isset(self::OTHER_ACCOUNT_PERMISSIONS[$operation])) {
      return AccessResult::forbidden('Unknown application password operation.');
    }
    $user = $this->resolve($route_match->getParameter('user'), 'user');
    if (!$user instanceof UserInterface || $user->isAnonymous()) {
      return AccessResult::neutral('No account to manage application passwords for.');
    }

    $result = AccessResult::neutral();
    if ($route_match->getParameter('application_password') !== NULL) {
      $password = $this->resolve($route_match->getParameter('application_password'), 'application_password');
      if (!$password instanceof ApplicationPasswordInterface || (int) $password->getOwnerId() !== (int) $user->id()) {
        return AccessResult::forbidden('The application password does not belong to this account.');
      }
      $result->addCacheableDependency($password);
    }

    if ((int) $account->id() === (int) $user->id()) {
      return AccessResult::allowedIfHasPermission($account, 'use application passwords')
        ->cachePerUser()
        ->inheritCacheability($result);
    }
    return AccessResult::allowedIfHasPermissions($account, self::OTHER_ACCOUNT_PERMISSIONS[$operation], 'OR')
      ->cachePerUser()
      ->inheritCacheability($result);
  }

  /**
   * Resolves a route parameter that may or may not have been upcast.
   */
  protected function resolve(mixed $value, string $entity_type_id): mixed {
    if (is_object($value)) {
      return $value;
    }
    if (is_int($value) || (is_string($value) && ctype_digit($value))) {
      return $this->entityTypeManager->getStorage($entity_type_id)->load($value);
    }
    return NULL;
  }

}
