<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

/**
 * A freshly created application password and its plain-text value.
 *
 * The plain text exists only here, for the one response that shows it to its
 * owner. It cannot be serialized, so it can never reach a cache, the form
 * cache or a queue by accident.
 */
final class NewApplicationPassword {

  /**
   * Constructs the result.
   */
  public function __construct(
    public readonly ApplicationPasswordInterface $applicationPassword,
    #[\SensitiveParameter]
    private readonly string $password,
  ) {}

  /**
   * Returns the plain-text application password.
   */
  public function getPassword(): string {
    return $this->password;
  }

  /**
   * Keeps the password out of var_dump() and debug output.
   *
   * @return array<string, mixed>
   *   The entity ID, and a placeholder for the password.
   */
  public function __debugInfo(): array {
    return ['id' => $this->applicationPassword->id(), 'password' => '(redacted)'];
  }

  /**
   * Refuses serialization.
   *
   * @return array<string, mixed>
   *   Never returns.
   */
  public function __serialize(): array {
    throw new \LogicException('A new application password must never be serialized.');
  }

}
