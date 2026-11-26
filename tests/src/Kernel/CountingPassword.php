<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\Core\Password\PasswordInterface;

/**
 * Counts calls to the password service, to prove authentication avoids it.
 */
final class CountingPassword implements PasswordInterface {

  /**
   * Calls made, keyed by method.
   *
   * @var array<string, int>
   */
  public static array $calls = ['hash' => 0, 'check' => 0, 'needsRehash' => 0];

  /**
   * Constructs the spy.
   */
  public function __construct(
    protected PasswordInterface $inner,
  ) {}

  /**
   * {@inheritdoc}
   *
   * @param string $password
   *   The password.
   *
   * @return string
   *   The hash.
   */
  public function hash(#[\SensitiveParameter] $password) {
    static::$calls['hash']++;
    return $this->inner->hash($password);
  }

  /**
   * {@inheritdoc}
   *
   * @param string $password
   *   The password.
   * @param string|null $hash
   *   The hash.
   */
  public function check(#[\SensitiveParameter] $password, #[\SensitiveParameter] $hash): bool {
    static::$calls['check']++;
    return (bool) $this->inner->check($password, $hash);
  }

  /**
   * {@inheritdoc}
   *
   * @param string $hash
   *   The hash.
   */
  public function needsRehash(#[\SensitiveParameter] $hash): bool {
    static::$calls['needsRehash']++;
    return (bool) $this->inner->needsRehash($hash);
  }

}
