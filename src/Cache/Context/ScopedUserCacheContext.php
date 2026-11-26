<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Cache\Context;

use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Cache\Context\CacheContextInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;

/**
 * Decorates the "user" cache context with the application password scope.
 *
 * Core assumes one user ID means one set of permissions and roles: it drops
 * "user.permissions" and "user.roles" from cache keys that also vary by
 * "user". A scoped application password breaks that assumption, as the same
 * user ID then acts with fewer permissions and roles. Adding the scope key to
 * the "user" value ("5:scope-…") restores it: every per-user cache entry is
 * kept apart for each scope, so nothing cached for the owner's own session is
 * served to a narrower password, or the other way round. Requests without a
 * scoped password get the plain user ID, so their cache entries are as
 * before.
 */
final class ScopedUserCacheContext implements CacheContextInterface {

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
  public static function getLabel(): TranslatableMarkup {
    return new TranslatableMarkup('User');
  }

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
