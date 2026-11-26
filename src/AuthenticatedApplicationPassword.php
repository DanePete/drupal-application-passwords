<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\Core\Session\AccountInterface;

/**
 * The application password that authenticated the current request.
 *
 * An immutable snapshot taken at authentication time, so that code acting on
 * the request (MCP servers, tool runners, audit and revision logging) can
 * record the acting application separately from the user it acts as. The
 * user is the executor and authors revisions; this object is the provenance.
 *
 * It never contains the secret or its hash.
 */
final class AuthenticatedApplicationPassword {

  /**
   * Constructs the snapshot.
   *
   * @param int $id
   *   The application password entity ID.
   * @param string $uuid
   *   The application password UUID: the stable ID to store in audit records.
   * @param string $label
   *   The name given to the password.
   * @param int $ownerId
   *   The user ID the request is authenticated as.
   * @param string $selector
   *   The public selector.
   * @param string[] $routeGroups
   *   The route groups the password is limited to; empty for none.
   * @param string[] $permissions
   *   The permissions the password is limited to; empty for none.
   * @param string[] $roles
   *   The roles the password is limited to acting with; empty for none.
   * @param string[] $ownerRoles
   *   The owner's roles when the request was authenticated, including
   *   "authenticated".
   * @param int|null $createdBy
   *   The ID of the account that created the password, if recorded.
   * @param int $created
   *   When the password was created.
   * @param int|null $expires
   *   When the password expires, or NULL.
   * @param string $scheme
   *   How the client sent it: 'basic' or 'bearer'.
   * @param string[]|null $creatorRoles
   *   For a password made for another account: its creator's roles at this
   *   request, with "authenticated". NULL when the owner or the command line
   *   made it.
   * @param string[]|null $creatorPermissions
   *   For a password made for another account: its creator's permissions at
   *   this request. NULL when the owner or the command line made it, or when
   *   the creator holds every permission.
   */
  public function __construct(
    public readonly int $id,
    public readonly string $uuid,
    public readonly string $label,
    public readonly int $ownerId,
    public readonly string $selector,
    public readonly array $routeGroups,
    public readonly array $permissions,
    public readonly array $roles,
    public readonly array $ownerRoles,
    public readonly ?int $createdBy,
    public readonly int $created,
    public readonly ?int $expires,
    public readonly string $scheme,
    public readonly ?array $creatorRoles = NULL,
    public readonly ?array $creatorPermissions = NULL,
  ) {}

  /**
   * The memoized scope key.
   */
  private ?string $scopeKey = NULL;

  /**
   * Creates a snapshot of an application password entity.
   *
   * @param \Drupal\application_passwords\ApplicationPasswordInterface $application_password
   *   The password.
   * @param \Drupal\Core\Session\AccountInterface $owner
   *   The owner, as loaded for this request.
   * @param string $scheme
   *   The scheme the client used: 'basic' or 'bearer'.
   * @param string[]|null $creator_roles
   *   The creator's current roles, for a password made for another account.
   * @param string[]|null $creator_permissions
   *   The creator's current permissions, for a password made for another
   *   account whose creator does not hold every permission.
   */
  public static function fromEntity(ApplicationPasswordInterface $application_password, AccountInterface $owner, string $scheme, ?array $creator_roles = NULL, ?array $creator_permissions = NULL): self {
    return new self(
      (int) $application_password->id(),
      (string) $application_password->uuid(),
      (string) $application_password->label(),
      (int) $application_password->getOwnerId(),
      $application_password->getSelector(),
      $application_password->getRouteGroups(),
      $application_password->getScopedPermissions(),
      $application_password->getScopedRoles(),
      array_values(array_unique(array_merge([AccountInterface::AUTHENTICATED_ROLE], $owner->getRoles(TRUE)))),
      $application_password->getCreatorId(),
      $application_password->getCreatedTime(),
      $application_password->getExpiry(),
      $scheme,
      $creator_roles,
      $creator_permissions,
    );
  }

  /**
   * Whether the password is limited to a subset of the owner's permissions.
   */
  public function hasPermissionScope(): bool {
    return $this->permissions !== [];
  }

  /**
   * Whether the password is limited to some of the owner's roles.
   */
  public function hasRoleScope(): bool {
    return $this->roles !== [];
  }

  /**
   * Whether the password is limited by its creator's current permissions.
   */
  public function hasCreatorScope(): bool {
    return $this->creatorPermissions !== NULL;
  }

  /**
   * Whether the password is limited by permission, role or creator.
   */
  public function isScoped(): bool {
    return $this->hasPermissionScope() || $this->hasRoleScope() || $this->hasCreatorScope();
  }

  /**
   * Whether the password is limited to some route groups.
   */
  public function hasRouteGroupScope(): bool {
    return $this->routeGroups !== [];
  }

  /**
   * Returns the roles the request acts with, as role checks see them.
   *
   * - Limited to roles: the owner's roles that are in the scope (and that a
   *   creating account still holds).
   * - Limited to permissions only: just "authenticated", so every check
   *   keyed on a role (Views role access, block visibility, node grants by
   *   role, hasRole()) fails closed instead of seeing roles whose
   *   permissions were cut away.
   * - Made for another account, with neither: the roles owner and creator
   *   both hold now.
   * - Not limited: all of the owner's roles.
   *
   * @return string[]
   *   Role IDs, always including "authenticated".
   */
  public function getEffectiveRoles(): array {
    if ($this->hasRoleScope()) {
      return $this->getPermissionRoles();
    }
    if ($this->hasPermissionScope()) {
      return [AccountInterface::AUTHENTICATED_ROLE];
    }
    if ($this->creatorRoles !== NULL) {
      return array_values(array_unique(array_merge([AccountInterface::AUTHENTICATED_ROLE], array_intersect($this->ownerRoles, $this->creatorRoles))));
    }
    return $this->ownerRoles;
  }

  /**
   * Returns the roles whose permissions the password may draw on.
   *
   * A role scope is the roles chosen when the password was made, that the
   * owner still holds, and, for a password made for another account, that
   * its creator still holds. Without a role scope the creator's roles do not
   * matter: the permission list and the creator's current permissions narrow
   * the permissions instead, whichever roles grant them.
   *
   * @return string[]
   *   The owner's roles in the role scope (all of them without one), plus
   *   "authenticated".
   */
  public function getPermissionRoles(): array {
    if (!$this->hasRoleScope()) {
      return $this->ownerRoles;
    }
    $roles = array_intersect($this->ownerRoles, $this->roles);
    if ($this->creatorRoles !== NULL) {
      $roles = array_intersect($roles, $this->creatorRoles);
    }
    return array_values(array_unique(array_merge([AccountInterface::AUTHENTICATED_ROLE], $roles)));
  }

  /**
   * Returns a key for everything the scope depends on, for cache variation.
   *
   * Two requests with the same key have the same effective permissions and
   * roles, so they may share cache entries: it covers the permission list,
   * the role scope, the owner's current roles and, for a password made for
   * another account, its creator's current roles and permissions.
   */
  public function getScopeKey(): string {
    if ($this->scopeKey === NULL) {
      $parts = [];
      foreach ([$this->permissions, $this->roles, $this->ownerRoles, $this->creatorRoles, $this->creatorPermissions] as $list) {
        if ($list === NULL) {
          $parts[] = '*';
          continue;
        }
        sort($list);
        $parts[] = implode(',', $list);
      }
      $this->scopeKey = substr(hash('sha256', implode('|', $parts)), 0, 32);
    }
    return $this->scopeKey;
  }

  /**
   * Returns provenance data for audit records, without any secret.
   *
   * @return array{type: string, id: int, uuid: string, label: string, uid: int, created_by: int|null}
   *   The acting credential: what to store next to the executor's user ID.
   */
  public function toProvenance(): array {
    return [
      'type' => 'application_password',
      'id' => $this->id,
      'uuid' => $this->uuid,
      'label' => $this->label,
      'uid' => $this->ownerId,
      'created_by' => $this->createdBy,
    ];
  }

}
