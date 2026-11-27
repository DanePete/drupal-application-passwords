<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\application_passwords\Token\Token;
use Drupal\Core\Session\AccountInterface;
use Drupal\user\UserInterface;

/**
 * Creates, finds, records and revokes application passwords.
 *
 * Use this service rather than the entity storage: it is the only path that
 * generates and hashes secrets, enforces the site's limits and dispatches the
 * created event.
 */
interface ApplicationPasswordManagerInterface {

  /**
   * Checks a would-be application password against the site's rules.
   *
   * @param \Drupal\user\UserInterface $owner
   *   The account the password will authenticate as.
   * @param string $label
   *   The name for the password.
   * @param array{expires?: int|null, route_groups?: string[], permissions?: string[], roles?: string[], allowed_ips?: string[], notify?: bool} $options
   *   - expires: Unix time the password stops working, or NULL for never.
   *   - route_groups: Route group IDs to limit it to; empty for none.
   *   - permissions: Permissions to limit it to; empty for all of the owner's.
   *   - roles: The owner's roles it may act with; empty for all of them.
   *   - allowed_ips: IP addresses or CIDR ranges; empty for any address.
   *   - notify: Whether to email the owner when someone else creates it;
   *     defaults to the site setting.
   * @param \Drupal\Core\Session\AccountInterface|null $creator
   *   Who is creating it. When that is not the owner, the creator needs
   *   "create application passwords for other accounts", and the password is
   *   limited to permissions and roles both hold; authentication limits it
   *   again to what the creator holds at each request. NULL means the command
   *   line or trusted code: not limited, but still recorded as "not the
   *   owner".
   *
   * @return array<string, \Drupal\Core\StringTranslation\TranslatableMarkup>
   *   Error messages keyed by 'label', 'expires', 'route_groups',
   *   'permissions', 'roles', 'allowed_ips', or '' for the password as a
   *   whole. Empty when the password may be created.
   */
  public function validate(UserInterface $owner, string $label, array $options = [], ?AccountInterface $creator = NULL): array;

  /**
   * Creates an application password.
   *
   * @param \Drupal\user\UserInterface $owner
   *   The account the password will authenticate as.
   * @param string $label
   *   The name for the password.
   * @param array{expires?: int|null, route_groups?: string[], permissions?: string[], roles?: string[], allowed_ips?: string[], notify?: bool} $options
   *   See ::validate().
   * @param \Drupal\Core\Session\AccountInterface|null $creator
   *   See ::validate(). For another account with no permission list, the
   *   password gets an explicit list of the permissions both hold now.
   *
   * @return \Drupal\application_passwords\NewApplicationPassword
   *   The saved entity and the plain-text password, which cannot be
   *   retrieved again.
   *
   * @throws \InvalidArgumentException
   *   When ::validate() reports errors.
   */
  public function create(UserInterface $owner, string $label, array $options = [], ?AccountInterface $creator = NULL): NewApplicationPassword;

  /**
   * Finds the application password a plain-text value belongs to.
   *
   * Returns NULL for malformed values, unknown selectors and wrong secrets
   * alike. It does not check expiry, the owner or IP limits.
   */
  public function findByToken(#[\SensitiveParameter] string $token): ?ApplicationPasswordInterface;

  /**
   * Checks a password against the stored hash of its selector.
   *
   * Reads the selector's row directly, without loading the entity, so that a
   * wrong secret for a real password costs as much time as a made-up one.
   *
   * @param \Drupal\application_passwords\Token\Token $token
   *   The parsed password.
   *
   * @return array{id: int|null, genuine: bool}
   *   The password ID when a password has the selector, otherwise NULL; and
   *   whether the secret matches.
   */
  public function checkToken(Token $token): array;

  /**
   * Loads an application password by ID.
   */
  public function load(int $id): ?ApplicationPasswordInterface;

  /**
   * Finds an application password by its public selector.
   */
  public function findBySelector(string $selector): ?ApplicationPasswordInterface;

  /**
   * Loads a user's application passwords, newest first.
   *
   * @return \Drupal\application_passwords\ApplicationPasswordInterface[]
   *   The passwords, keyed by ID. Bounded by the per-user maximum.
   */
  public function loadForUser(int $uid): array;

  /**
   * Counts a user's application passwords, expired ones included.
   */
  public function countForUser(int $uid): int;

  /**
   * Counts a user's application passwords that have not expired.
   *
   * This is what the per-account limit applies to.
   */
  public function countActiveForUser(int $uid): int;

  /**
   * Records that a password authenticated a request.
   *
   * Writes at most once per configured interval, straight to the table so a
   * busy integration does not save the entity (and run its hooks) on every
   * request. The IP address is stored only if IP retention is enabled.
   */
  public function recordUse(ApplicationPasswordInterface $application_password, ?string $ip): void;

  /**
   * Revokes (deletes) one application password.
   *
   * @param \Drupal\application_passwords\ApplicationPasswordInterface $application_password
   *   The password.
   * @param string $reason
   *   One of the ApplicationPasswordEvents::REASON_* constants.
   */
  public function revoke(ApplicationPasswordInterface $application_password, string $reason): void;

  /**
   * Revokes every application password a user owns.
   *
   * @param int $uid
   *   The owner's user ID.
   * @param string $reason
   *   One of the ApplicationPasswordEvents::REASON_* constants.
   *
   * @return int
   *   How many were revoked.
   */
  public function revokeAllForUser(int $uid, string $reason): int;

  /**
   * Revokes the passwords an account created for other accounts.
   *
   * Used when the creator is blocked or deleted, so a departing or
   * compromised administrator leaves no credentials behind.
   *
   * @return int
   *   How many were revoked.
   */
  public function revokeCreatedForOthers(int $creator_uid, string $reason): int;

  /**
   * Revokes passwords left behind by an earlier account with this user ID.
   *
   * When an account's rows were removed behind the entity API, its passwords
   * were never revoked. A new account that is given the same user ID is
   * another account: passwords it does not own (by UUID) as owner or as
   * creator are revoked when it is created. They could never authenticate
   * anyway, as the UUID is checked on every request; this removes them from
   * the new account's list.
   *
   * @return int
   *   How many were revoked.
   */
  public function revokeOrphans(int $uid, string $uuid): int;

  /**
   * Returns the permissions a password for this owner may be limited to.
   *
   * @param \Drupal\user\UserInterface $owner
   *   The owner.
   * @param \Drupal\Core\Session\AccountInterface|null $creator
   *   When another account creates it, also limited to the creator's.
   *
   * @return array<string, array<string, mixed>>
   *   Permission definitions from the permission handler, keyed by machine
   *   name, filtered to those the owner (and creator) currently have.
   */
  public function getGrantablePermissions(UserInterface $owner, ?AccountInterface $creator = NULL): array;

  /**
   * Returns the roles a password for this owner may be limited to.
   *
   * @param \Drupal\user\UserInterface $owner
   *   The owner.
   * @param \Drupal\Core\Session\AccountInterface|null $creator
   *   When another account creates it, also limited to the creator's roles.
   *
   * @return array<string, string>
   *   Role labels keyed by role ID; "authenticated" is always included and
   *   so is not listed.
   */
  public function getGrantableRoles(UserInterface $owner, ?AccountInterface $creator = NULL): array;

}
