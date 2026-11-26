<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

/**
 * Turns a calendar date into the moment an application password expires.
 */
final class ExpiryDate {

  /**
   * Returns the end of a YYYY-MM-DD day in a time zone, or NULL if invalid.
   *
   * Strict on purpose: impossible dates such as 2027-02-30 are rejected
   * rather than rolled over into the next month, and anything but four-digit
   * years is refused.
   */
  public static function endOfDay(string $date, string $timezone): ?int {
    if (!preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', trim($date), $match)
      || !checkdate((int) $match[2], (int) $match[3], (int) $match[1])) {
      return NULL;
    }
    try {
      $end = new \DateTimeImmutable(sprintf('%s-%s-%s 23:59:59', $match[1], $match[2], $match[3]), new \DateTimeZone($timezone));
    }
    catch (\Exception) {
      return NULL;
    }
    return $end->getTimestamp();
  }

}
