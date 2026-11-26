<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Event;

use Drupal\Component\EventDispatcher\Event;
use Symfony\Component\HttpFoundation\Request;

/**
 * Dispatched when a request carrying an application password is refused.
 *
 * For security monitoring: count failures, alert on spikes, or block at the
 * edge. The password is identified by ID only when it was recognized.
 */
final class ApplicationPasswordAuthenticationFailedEvent extends Event {

  /**
   * Constructs the event.
   *
   * @param string $reason
   *   One of the ApplicationPasswordEvents::FAILURE_* constants.
   * @param int|null $applicationPasswordId
   *   The application password ID when the password was recognized (expired,
   *   wrong IP, blocked owner), otherwise NULL.
   * @param \Symfony\Component\HttpFoundation\Request $request
   *   The refused request.
   */
  public function __construct(
    protected readonly string $reason,
    protected readonly ?int $applicationPasswordId,
    protected readonly Request $request,
  ) {}

  /**
   * Returns why the request was refused.
   */
  public function getReason(): string {
    return $this->reason;
  }

  /**
   * Returns the recognized application password ID, if any.
   */
  public function getApplicationPasswordId(): ?int {
    return $this->applicationPasswordId;
  }

  /**
   * Returns the refused request.
   */
  public function getRequest(): Request {
    return $this->request;
  }

}
