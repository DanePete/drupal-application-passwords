<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Event;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\Component\EventDispatcher\Event;

/**
 * Base class for events about one application password.
 */
abstract class ApplicationPasswordEventBase extends Event {

  /**
   * Constructs the event.
   */
  public function __construct(
    protected readonly ApplicationPasswordInterface $applicationPassword,
  ) {}

  /**
   * Returns the application password.
   */
  public function getApplicationPassword(): ApplicationPasswordInterface {
    return $this->applicationPassword;
  }

}
