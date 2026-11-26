<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Password;

use Drupal\Core\Password\PasswordInterface;

/**
 * Tells a login rehash apart from a real account password change.
 *
 * When a stored hash is out of date, core rehashes the password the user just
 * logged in with and saves the account. By the time user hooks run, the
 * plain text is gone and the saved hash differs either way, so "revoke on
 * password change" would otherwise revoke every application password of
 * every user on their next login after a PHP upgrade (PHP 8.4 raised the
 * default bcrypt cost from 10 to 12, so this happens on real sites).
 *
 * This decorator only observes: when check() succeeds against a hash that
 * needs rehashing, it remembers a digest of that plain text for the rest of
 * the request, and when hash() is later given the same plain text it records
 * the new hash as a rehash of the old one. Results are passed through
 * unchanged.
 */
final class RehashTrackingPassword implements PasswordInterface {

  /**
   * Out-of-date hashes verified this request, keyed by plain-text digest.
   *
   * @var array<string, string>
   */
  protected array $verified = [];

  /**
   * Old hashes keyed by the new hash that replaced them by rehashing.
   *
   * @var array<string, string>
   */
  protected array $rehashed = [];

  /**
   * Constructs the decorator.
   */
  public function __construct(
    protected PasswordInterface $inner,
  ) {}

  /**
   * {@inheritdoc}
   *
   * @param string $password
   *   The plain-text password.
   *
   * @return string
   *   The hash, or FALSE on failure (returned unchanged from the inner
   *   service, so no return type is declared).
   */
  public function hash(#[\SensitiveParameter] $password) {
    $hash = $this->inner->hash($password);
    if ($hash && $this->verified !== []) {
      $digest = $this->digest((string) $password);
      if (isset($this->verified[$digest])) {
        $this->rehashed[$hash] = $this->verified[$digest];
      }
    }
    return $hash;
  }

  /**
   * {@inheritdoc}
   *
   * @param string $password
   *   The plain-text password.
   * @param string|null $hash
   *   The stored hash.
   */
  public function check(#[\SensitiveParameter] $password, #[\SensitiveParameter] $hash): bool {
    $result = (bool) $this->inner->check($password, $hash);
    if ($result && is_string($hash) && $this->inner->needsRehash($hash)) {
      // Core trims before hashing when it saves, so remember both forms.
      $this->verified[$this->digest((string) $password)] = $hash;
      $this->verified[$this->digest(trim((string) $password))] = $hash;
    }
    return $result;
  }

  /**
   * {@inheritdoc}
   *
   * @param string $hash
   *   The stored hash.
   */
  public function needsRehash(#[\SensitiveParameter] $hash): bool {
    return (bool) $this->inner->needsRehash($hash);
  }

  /**
   * Whether a new hash was produced by rehashing the old one's password.
   */
  public function isRehash(string $old_hash, string $new_hash): bool {
    return isset($this->rehashed[$new_hash]) && hash_equals($this->rehashed[$new_hash], $old_hash);
  }

  /**
   * Returns a digest of a plain-text password, never stored beyond memory.
   */
  protected function digest(#[\SensitiveParameter] string $password): string {
    return hash('sha256', $password);
  }

}
