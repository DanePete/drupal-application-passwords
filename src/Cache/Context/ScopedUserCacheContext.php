<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Cache\Context;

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
 * served to a narrower password, or the other way round.
 */
final class ScopedUserCacheContext extends ScopedCacheContextBase {

  /**
   * {@inheritdoc}
   */
  public static function getLabel(): TranslatableMarkup {
    return new TranslatableMarkup('User');
  }

}
