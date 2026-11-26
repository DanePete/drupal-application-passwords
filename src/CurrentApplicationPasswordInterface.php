<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

/**
 * Tells whether, and with which application password, a request was made.
 *
 * Use it to record the acting application apart from the user: the current
 * user is who the request acts as, this is what it acted through.
 *
 * @code
 * $current = \Drupal::service(CurrentApplicationPasswordInterface::class)->get();
 * if ($current) {
 *   $provenance = $current->toProvenance();
 * }
 * @endcode
 */
interface CurrentApplicationPasswordInterface {

  /**
   * The main request attribute holding the AuthenticatedApplicationPassword.
   */
  public const REQUEST_ATTRIBUTE = '_application_password';

  /**
   * Returns the password that authenticated the main request, if any.
   *
   * It is set only after the password was checked on this request (hash,
   * expiry, owner status, IP limits), so a revoked or expired password is
   * never reported.
   */
  public function get(): ?AuthenticatedApplicationPassword;

}
