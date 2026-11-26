<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Cache\Context;

use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Cache\Context\CalculatedCacheContextInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;

/**
 * Decorates the "user.roles" cache context with the password scope.
 *
 * Code that caches by "user.roles" alone assumes the same roles mean the same
 * permissions. Under a scoped password they do not: a password limited to
 * permissions acts with only "authenticated" but keeps its listed
 * permissions, which an ordinary "authenticated" user does not have. Without
 * this, an entry built for the password would be served to every
 * authenticated-only user, and one built for them to the password. Adding the
 * scope key ("authenticated:scope-…") keeps them apart; other requests get
 * core's value unchanged.
 */
final class ScopedUserRolesCacheContext implements CalculatedCacheContextInterface {

  /**
   * Constructs the decorator.
   */
  public function __construct(
    protected CalculatedCacheContextInterface $inner,
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
    protected AccountInterface $currentUser,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getLabel(): TranslatableMarkup {
    return new TranslatableMarkup("User's roles");
  }

  /**
   * {@inheritdoc}
   */
  public function getContext($role = NULL): string {
    $value = (string) $this->inner->getContext($role);
    $scope = ApplicationPasswordCacheContext::scopeFor($this->currentApplicationPassword, $this->currentUser);
    return $scope === NULL ? $value : $value . ':' . $scope;
  }

  /**
   * {@inheritdoc}
   */
  public function getCacheableMetadata($role = NULL): CacheableMetadata {
    return $this->inner->getCacheableMetadata($role);
  }

}
