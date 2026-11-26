<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Event;

use Drupal\application_passwords\ApplicationPasswordInterface;

/**
 * Dispatched when an application password is revoked (deleted).
 *
 * Dispatched while the entity is being deleted, so it is still loadable from
 * the event but no longer authenticates anything.
 */
final class ApplicationPasswordRevokedEvent extends ApplicationPasswordEventBase {

  /**
   * Constructs the event.
   *
   * @param \Drupal\application_passwords\ApplicationPasswordInterface $application_password
   *   The application password.
   * @param string $reason
   *   One of the ApplicationPasswordEvents::REASON_* constants, or a reason a
   *   module defines.
   */
  public function __construct(
    ApplicationPasswordInterface $application_password,
    protected readonly string $reason,
  ) {
    parent::__construct($application_password);
  }

  /**
   * Returns why the password was revoked.
   */
  public function getReason(): string {
    return $this->reason;
  }

}
