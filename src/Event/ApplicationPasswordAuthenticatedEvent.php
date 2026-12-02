<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Event;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * Dispatched when an application password is about to authenticate a request.
 *
 * Every built-in check has passed. A subscriber can still refuse, for example
 * to apply an organization-wide IP policy or a maintenance freeze. A refusal
 * is a 403, dispatches the failure event and is logged at most once a day; as
 * the password is genuine, flood control does not count it. Runs on every
 * request that carries an application password, so keep subscribers cheap.
 */
final class ApplicationPasswordAuthenticatedEvent extends ApplicationPasswordEventBase {

  /**
   * Why a subscriber refused, if one did.
   */
  protected ?string $denialReason = NULL;

  /**
   * Constructs the event.
   */
  public function __construct(
    ApplicationPasswordInterface $application_password,
    protected readonly Request $request,
  ) {
    parent::__construct($application_password);
  }

  /**
   * Returns the request being authenticated.
   */
  public function getRequest(): Request {
    return $this->request;
  }

  /**
   * Refuses the password for this request.
   *
   * @param string $reason
   *   A reason for the site log. It is not shown to the client and must not
   *   contain personal data.
   */
  public function deny(string $reason): void {
    $this->denialReason = $reason;
    $this->stopPropagation();
  }

  /**
   * Whether a subscriber refused the password.
   */
  public function isDenied(): bool {
    return $this->denialReason !== NULL;
  }

  /**
   * Returns the reason given by the subscriber that refused, if any.
   */
  public function getDenialReason(): ?string {
    return $this->denialReason;
  }

}
