<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Cache\Context;

use Drupal\Core\StringTranslation\TranslatableMarkup;

/**
 * Decorates the "user.is_super_user" cache context with the password scope.
 *
 * A scoped password for user 1 does not have every permission, so something
 * cached for "the super user" in user 1's own session must not be served to
 * it, and the other way round.
 */
final class ScopedIsSuperUserCacheContext extends ScopedCacheContextBase {

  /**
   * {@inheritdoc}
   */
  public static function getLabel(): TranslatableMarkup {
    return new TranslatableMarkup('Is super user');
  }

}
