<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Reads the authenticating application password from the main request.
 *
 * The main request, not the current one, because authentication only runs on
 * the main request while subrequests (error pages, BigPipe) inherit its user.
 * Nothing is cached here, so the answer always reflects this request's own
 * authentication.
 */
final class CurrentApplicationPassword implements CurrentApplicationPasswordInterface {

  /**
   * Constructs the service.
   */
  public function __construct(
    protected RequestStack $requestStack,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function get(): ?AuthenticatedApplicationPassword {
    $value = $this->requestStack->getMainRequest()?->attributes->get(self::REQUEST_ATTRIBUTE);
    return $value instanceof AuthenticatedApplicationPassword ? $value : NULL;
  }

}
