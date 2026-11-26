<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Event;

/**
 * Event names and revocation reasons for application passwords.
 */
final class ApplicationPasswordEvents {

  /**
   * A password was created; the event carries the entity, never the secret.
   *
   * @see \Drupal\application_passwords\Event\ApplicationPasswordCreatedEvent
   */
  public const CREATED = 'application_passwords.created';

  /**
   * A password passed every check; subscribers may still refuse it.
   *
   * Dispatched on every authenticated request, so subscribers must be cheap.
   *
   * The password's scope is not in effect yet: the current application
   * password is set only once every check, this event included, has passed.
   * Subscribers must not check the owner's permissions or build anything that
   * caches them for the request: core keeps the permissions hash per account
   * for the rest of the request, so a hash computed here would be the owner's
   * full one. Decide from the event's password and request instead.
   *
   * @see \Drupal\application_passwords\Event\ApplicationPasswordAuthenticatedEvent
   */
  public const AUTHENTICATED = 'application_passwords.authenticated';

  /**
   * A request carried an application password that was refused.
   *
   * @see \Drupal\application_passwords\Event\ApplicationPasswordAuthenticationFailedEvent
   */
  public const AUTHENTICATION_FAILED = 'application_passwords.authentication_failed';

  /**
   * A password was revoked (deleted).
   *
   * @see \Drupal\application_passwords\Event\ApplicationPasswordRevokedEvent
   */
  public const REVOKED = 'application_passwords.revoked';

  /**
   * Revoked by its owner.
   */
  public const REASON_OWNER = 'owner';

  /**
   * Revoked by an administrator.
   */
  public const REASON_ADMINISTRATOR = 'administrator';

  /**
   * Revoked by a request authenticated with the password itself.
   */
  public const REASON_SELF = 'self';

  /**
   * Revoked from the command line.
   */
  public const REASON_COMMAND = 'command';

  /**
   * Revoked because the owner's account password changed.
   */
  public const REASON_PASSWORD_CHANGED = 'password_changed';

  /**
   * Revoked because the owner's account was blocked.
   */
  public const REASON_ACCOUNT_BLOCKED = 'account_blocked';

  /**
   * Revoked because the owner's account was deleted.
   */
  public const REASON_ACCOUNT_DELETED = 'account_deleted';

  /**
   * Revoked because the account that created it was blocked or deleted.
   *
   * Applies to passwords created for another account.
   */
  public const REASON_CREATOR_REMOVED = 'creator_removed';

  /**
   * Deleted by cron after it had been expired for the retention period.
   */
  public const REASON_EXPIRED = 'expired';

  /**
   * Deleted through the entity API without a reason being given.
   */
  public const REASON_DELETED = 'deleted';

  /**
   * Failure: no password has this selector (unknown, revoked or made up).
   */
  public const FAILURE_INVALID = 'invalid';

  /**
   * Failure: the selector is real but the secret does not match.
   */
  public const FAILURE_WRONG_SECRET = 'wrong_secret';

  /**
   * Failure: the HTTP Basic user name is not the password's owner.
   */
  public const FAILURE_USERNAME = 'username_mismatch';

  /**
   * Failure: the password has expired.
   */
  public const FAILURE_EXPIRED = 'expired';

  /**
   * Failure: the owner is blocked, missing or lacks the permission to use it.
   */
  public const FAILURE_ACCOUNT = 'account';

  /**
   * Failure: the creator of a password made for others cannot grant it.
   *
   * The creator is gone or blocked, or no longer holds "create application
   * passwords for other accounts".
   */
  public const FAILURE_CREATOR = 'creator';

  /**
   * Failure: the client's IP address is outside the password's allowed ranges.
   */
  public const FAILURE_IP = 'ip_not_allowed';

  /**
   * Failure: an event subscriber refused the password.
   */
  public const FAILURE_DENIED = 'denied';

  /**
   * Failure: the request came over plain HTTP.
   */
  public const FAILURE_INSECURE = 'insecure';

  /**
   * Failure: too many failed attempts from this IP address.
   */
  public const FAILURE_FLOOD = 'flood';

}
