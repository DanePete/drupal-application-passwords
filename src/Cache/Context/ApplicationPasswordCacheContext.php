<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Cache\Context;

use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Cache\Context\CacheContextInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;

/**
 * Cache context ID: 'user.application_password'.
 *
 * Varies by the scope of the application password that authenticated the
 * request, for the account the password belongs to: '0' for every other
 * account and for requests without a scoped password, so ordinary traffic is
 * not varied by it.
 *
 * It sits under "user" because it is implied by it: this module decorates
 * the "user" context to include the same scope key (ScopedUserCacheContext).
 * Being a "user.*" context also makes the access policy processor switch to
 * each account it calculates permissions for, which is what tells the
 * password's owner apart from other accounts with the same roles.
 */
final class ApplicationPasswordCacheContext implements CacheContextInterface {

  /**
   * Constructs the cache context.
   */
  public function __construct(
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
    protected AccountInterface $currentUser,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getLabel(): TranslatableMarkup {
    return new TranslatableMarkup('Application password scope');
  }

  /**
   * {@inheritdoc}
   */
  public function getContext(): string {
    return self::scopeFor($this->currentApplicationPassword, $this->currentUser) ?? '0';
  }

  /**
   * {@inheritdoc}
   */
  public function getCacheableMetadata(): CacheableMetadata {
    return new CacheableMetadata();
  }

  /**
   * Returns the scope key that applies to an account in this request.
   *
   * @return string|null
   *   "scope-<key>" when a scoped password authenticated the request and the
   *   account is its owner, otherwise NULL.
   */
  public static function scopeFor(CurrentApplicationPasswordInterface $current_application_password, AccountInterface $account): ?string {
    $current = $current_application_password->get();
    if ($current === NULL || !$current->isScoped() || (int) $account->id() !== $current->ownerId) {
      return NULL;
    }
    return 'scope-' . $current->getScopeKey();
  }

}
