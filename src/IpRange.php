<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Validates and matches the IP limits an application password can carry.
 */
final class IpRange {

  /**
   * Whether a value is an IPv4/IPv6 address or a CIDR range.
   */
  public static function isValid(string $value): bool {
    $parts = explode('/', $value, 2);
    $flags = FILTER_FLAG_IPV4 | FILTER_FLAG_IPV6;
    if (filter_var($parts[0], FILTER_VALIDATE_IP, $flags) === FALSE) {
      return FALSE;
    }
    if (!isset($parts[1])) {
      return TRUE;
    }
    $max = str_contains($parts[0], ':') ? 128 : 32;
    return ctype_digit($parts[1]) && (int) $parts[1] <= $max;
  }

  /**
   * Whether a client address falls in any of the ranges.
   *
   * @param string|null $ip
   *   The client address; NULL never matches.
   * @param string[] $ranges
   *   Addresses or CIDR ranges.
   */
  public static function matches(?string $ip, array $ranges): bool {
    if ($ip === NULL || $ip === '') {
      return FALSE;
    }
    return IpUtils::checkIp($ip, $ranges);
  }

  /**
   * Splits free text (one per line, or comma separated) into trimmed values.
   *
   * @return string[]
   *   The non-empty, unique values.
   */
  public static function split(string $text): array {
    $values = preg_split('/[\s,]+/', $text, -1, PREG_SPLIT_NO_EMPTY) ?: [];
    return array_values(array_unique($values));
  }

}
