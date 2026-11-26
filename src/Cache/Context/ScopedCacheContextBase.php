<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Cache\Context;

use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Cache\Context\CacheContextInterface;
use Drupal\Core\Session\AccountInterface;

/**
 * Base for decorators that add the application password scope to a context.
 *
 * Under a scoped password the same account acts with fewer permissions and
 * roles than in its own session, so any cache that varies only by who the
 * user is must keep the two apart. Requests without a scoped password get the
 * decorated context's own value, so their cache entries are as before.
 *
 * @see \Drupal\application_passwords\Cache\Context\ApplicationPasswordCacheContext::scopeFor()
 */
abstract class ScopedCacheContextBase implements CacheContextInterface {

  /**
   * Constructs the decorator.
   */
  public function __construct(
    protected CacheContextInterface $inner,
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
    protected AccountInterface $currentUser,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function getContext(): string {
    $value = (string) $this->inner->getContext();
    $scope = ApplicationPasswordCacheContext::scopeFor($this->currentApplicationPassword, $this->currentUser);
    return $scope === NULL ? $value : $value . ':' . $scope;
  }

  /**
   * {@inheritdoc}
   */
  public function getCacheableMetadata(): CacheableMetadata {
    return $this->inner->getCacheableMetadata();
  }

}
