<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Event;

/**
 * Dispatched after an application password is created.
 *
 * The plain-text password is deliberately not available: it exists only in
 * the response that shows it to its owner.
 */
final class ApplicationPasswordCreatedEvent extends ApplicationPasswordEventBase {

}
