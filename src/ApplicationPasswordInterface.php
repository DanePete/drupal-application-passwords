<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\Core\Entity\ContentEntityInterface;
use Drupal\user\EntityOwnerInterface;
use Drupal\user\UserInterface;

/**
 * An application password: a named, revocable credential for one user.
 *
 * Application passwords are immutable once created; to change a scope or an
 * expiry, create a new one and revoke the old. Only the selector and a hash
 * of the secret are stored, so the password itself can never be read back.
 */
interface ApplicationPasswordInterface extends ContentEntityInterface, EntityOwnerInterface {

  /**
   * Returns the owner, or NULL if the account no longer exists.
   *
   * EntityOwnerInterface::getOwner() promises an account; this does not, for
   * code that must not fail on an orphaned row. An account that now holds
   * the owner's user ID but not the owner's UUID (the ID was reused after
   * the owner's rows were removed without the entity API) is not the owner,
   * and NULL is returned.
   */
  public function getOwnerAccount(): ?UserInterface;

  /**
   * Returns the public lookup selector.
   */
  public function getSelector(): string;

  /**
   * Returns the identifier shown in lists and logs ("dap_<selector>…").
   */
  public function getDisplayIdentifier(): string;

  /**
   * Returns the stored hash of the secret.
   */
  public function getSecretHash(): string;

  /**
   * Returns the route group IDs this password is limited to.
   *
   * @return string[]
   *   Route group IDs. Empty means the password is not limited by route group.
   */
  public function getRouteGroups(): array;

  /**
   * Returns the permissions this password is limited to.
   *
   * @return string[]
   *   Permission machine names. Empty means all of the owner's permissions.
   */
  public function getScopedPermissions(): array;

  /**
   * Whether the password is limited to a subset of the owner's permissions.
   */
  public function hasPermissionScope(): bool;

  /**
   * Returns the roles this password is limited to acting with.
   *
   * @return string[]
   *   Role IDs. Empty means the password is not limited by role.
   */
  public function getScopedRoles(): array;

  /**
   * Whether the password is limited to some of the owner's roles.
   */
  public function hasRoleScope(): bool;

  /**
   * Returns the account that created the password, if it still exists.
   *
   * NULL for passwords created from the command line or in code without a
   * creator, and for creators that no longer exist. Like the owner, an
   * account holding the creator's user ID but not the creator's UUID is not
   * the creator.
   */
  public function getCreator(): ?UserInterface;

  /**
   * Returns the ID of the account that created the password, if recorded.
   */
  public function getCreatorId(): ?int;

  /**
   * Returns the IP addresses and CIDR ranges the password may be used from.
   *
   * @return string[]
   *   Addresses or ranges. Empty means any address.
   */
  public function getAllowedIps(): array;

  /**
   * Returns the creation time.
   */
  public function getCreatedTime(): int;

  /**
   * Returns the expiry time, or NULL when the password does not expire.
   */
  public function getExpiry(): ?int;

  /**
   * Whether the password has expired at the given time.
   */
  public function isExpired(int $now): bool;

  /**
   * Returns when the password last authenticated a request, if ever.
   *
   * Recorded at most once per configured interval, so it can lag by that much.
   */
  public function getLastUsedTime(): ?int;

  /**
   * Returns the IP address of the last use, if one is retained.
   */
  public function getLastUsedIp(): ?string;

  /**
   * Sets why the password is being revoked, for the revoked event and log.
   *
   * @param string $reason
   *   One of the ApplicationPasswordEvents::REASON_* constants, or a reason a
   *   module defines.
   *
   * @return $this
   */
  public function setRevocationReason(string $reason): static;

  /**
   * Returns why the password is being revoked.
   */
  public function getRevocationReason(): string;

}
