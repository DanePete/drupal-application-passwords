<?php

declare(strict_types=1);

namespace Drupal\application_passwords_test\Controller;

use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\Core\Cache\CacheableJsonResponse;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\DependencyInjection\AutowireTrait;
use Drupal\Core\DependencyInjection\ContainerInjectionInterface;
use Drupal\Core\Session\AccountInterface;
use Symfony\Component\HttpFoundation\JsonResponse;

/**
 * Reports who a request is authenticated as, and through what.
 */
final class TestController implements ContainerInjectionInterface {

  use AutowireTrait;

  /**
   * Constructs the controller.
   */
  public function __construct(
    protected AccountInterface $currentUser,
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
  ) {}

  /**
   * Returns the current user and the provenance, uncached.
   */
  public function whoami(): JsonResponse {
    return new JsonResponse([
      'uid' => (int) $this->currentUser->id(),
      'provenance' => $this->currentApplicationPassword->get()?->toProvenance(),
      'reports' => $this->currentUser->hasPermission('access site reports'),
    ]);
  }

  /**
   * Returns whether the user is signed in and may see reports, cacheably.
   *
   * It varies by "user.permissions" and the authenticated role, as JSON:API
   * responses do, so Page Cache and Dynamic Page Cache both store it.
   */
  public function cached(): CacheableJsonResponse {
    $response = new CacheableJsonResponse([
      'authenticated' => $this->currentUser->isAuthenticated(),
      'reports' => $this->currentUser->hasPermission('access site reports'),
    ]);
    $response->addCacheableDependency((new CacheableMetadata())->addCacheContexts([
      'user.roles:authenticated',
      'user.permissions',
    ]));
    return $response;
  }

}
