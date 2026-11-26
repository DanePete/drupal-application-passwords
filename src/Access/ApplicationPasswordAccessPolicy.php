<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Access;

use Drupal\application_passwords\AuthenticatedApplicationPassword;
use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Session\AccessPolicyBase;
use Drupal\Core\Session\AccessPolicyInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Session\CalculatedPermissionsItem;
use Drupal\Core\Session\RefinableCalculatedPermissionsInterface;

/**
 * Limits a request's permissions to its application password's scope.
 *
 * For the owner of a scoped password, during that password's request:
 *
 * effective = (what the owner holds now)
 *           ∩ (permissions of the owner's roles in the role scope)
 *           ∩ (the permission list)
 *           ∩ (what the creator holds now, for a password made for another
 *              account).
 *
 * A missing role scope, permission list or creator does not narrow
 * anything, and the result can never exceed the owner or the creator. Super
 * users and admin roles keep "all permissions" only when the scope leaves
 * them untouched. Role changes, revoked role permissions, the creator's
 * changes and the scope all take effect on the next request: they are part of
 * the "user.application_password" cache context value.
 *
 * The policy is tagged with priority -10000, so it runs after every other
 * policy, in both the calculate and the alter phase: nothing another module
 * grants or adds can widen a scoped password.
 *
 * The request itself runs as a session whose roles are narrowed too (see
 * AuthenticatedApplicationPassword::getEffectiveRoles()). A password limited
 * to permissions only acts with just the "authenticated" role, so this
 * policy adds the permissions of the owner's real roles back before cutting
 * them down to the list.
 *
 * In every other access policy scope (for example the Group module's), a
 * permission-limited password, or one made for another account, gets
 * nothing: its list names Drupal permissions only, so other systems fail
 * closed. A password limited only by
 * role leaves other scopes to their own policies, which see the narrowed
 * roles.
 */
final class ApplicationPasswordAccessPolicy extends AccessPolicyBase {

  /**
   * Constructs the access policy.
   */
  public function __construct(
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
    protected EntityTypeManagerInterface $entityTypeManager,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function applies(string $scope): bool {
    return TRUE;
  }

  /**
   * {@inheritdoc}
   */
  public function calculatePermissions(AccountInterface $account, string $scope): RefinableCalculatedPermissionsInterface {
    $calculated = parent::calculatePermissions($account, $scope);
    $current = $this->scopedPasswordFor($account);
    if ($scope !== AccessPolicyInterface::SCOPE_DRUPAL || $current === NULL) {
      return $calculated;
    }
    [$is_admin, $permissions, $roles] = $this->rolePermissions($current->getPermissionRoles());
    foreach ($roles as $role) {
      $calculated->addCacheableDependency($role);
    }
    return $calculated->addItem(new CalculatedPermissionsItem($permissions, $is_admin));
  }

  /**
   * {@inheritdoc}
   */
  public function alterPermissions(AccountInterface $account, string $scope, RefinableCalculatedPermissionsInterface $calculated_permissions): void {
    $current = $this->scopedPasswordFor($account);
    if ($current === NULL) {
      return;
    }
    if ($scope !== AccessPolicyInterface::SCOPE_DRUPAL) {
      if ($current->hasPermissionScope() || $current->hasCreatorScope()) {
        $calculated_permissions->removeItemsByScope($scope);
      }
      return;
    }

    // What every policy granted: NULL means "all permissions".
    $granted = [];
    $granted_all = FALSE;
    foreach ($calculated_permissions->getItemsByScope(AccessPolicyInterface::SCOPE_DRUPAL) as $item) {
      $granted_all = $granted_all || $item->isAdmin();
      $granted = array_merge($granted, $item->getPermissions());
    }
    $sets = $granted_all ? [] : [array_unique($granted)];

    if ($current->hasRoleScope()) {
      [$roles_admin, $role_permissions] = $this->rolePermissions($current->getPermissionRoles());
      if (!$roles_admin) {
        $sets[] = $role_permissions;
      }
    }
    if ($current->hasPermissionScope()) {
      $sets[] = $current->permissions;
    }
    if ($current->creatorPermissions !== NULL) {
      $sets[] = $current->creatorPermissions;
    }
    if ($sets === []) {
      return;
    }

    $effective = count($sets) === 1 ? reset($sets) : array_intersect(...$sets);
    $calculated_permissions->removeItemsByScope(AccessPolicyInterface::SCOPE_DRUPAL);
    $calculated_permissions->addItem(new CalculatedPermissionsItem(array_values($effective), FALSE));
  }

  /**
   * {@inheritdoc}
   */
  public function getPersistentCacheContexts(): array {
    return ['user.application_password'];
  }

  /**
   * Returns the scoped password if it governs this account in this request.
   */
  protected function scopedPasswordFor(AccountInterface $account): ?AuthenticatedApplicationPassword {
    $current = $this->currentApplicationPassword->get();
    return $current !== NULL && $current->isScoped() && (int) $account->id() === $current->ownerId ? $current : NULL;
  }

  /**
   * Returns what a set of roles grants.
   *
   * @param string[] $role_ids
   *   Role IDs.
   *
   * @return array{bool, string[], \Drupal\user\Entity\Role[]}
   *   Whether any role is an admin role, the union of their permissions, and
   *   the loaded roles (for cache metadata).
   */
  protected function rolePermissions(array $role_ids): array {
    $is_admin = FALSE;
    $permissions = [];
    $roles = $this->entityTypeManager->getStorage('user_role')->loadMultiple($role_ids);
    foreach ($roles as $role) {
      $is_admin = $is_admin || $role->isAdmin();
      $permissions = array_merge($permissions, $role->getPermissions());
    }
    return [$is_admin, array_values(array_unique($permissions)), array_values($roles)];
  }

}
