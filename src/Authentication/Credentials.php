<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Authentication;

use Drupal\application_passwords\Token\Token;

/**
 * Application password credentials found on a request.
 */
final class Credentials {

  /**
   * Sent as HTTP Basic "username:password".
   */
  public const BASIC = 'basic';

  /**
   * Sent as "Authorization: Bearer <password>".
   */
  public const BEARER = 'bearer';

  /**
   * Constructs the credentials.
   *
   * @param string $scheme
   *   self::BASIC or self::BEARER.
   * @param string|null $username
   *   The HTTP Basic user name; NULL for bearer tokens.
   * @param \Drupal\application_passwords\Token\Token $token
   *   The parsed application password.
   */
  public function __construct(
    public readonly string $scheme,
    public readonly ?string $username,
    public readonly Token $token,
  ) {}

}
