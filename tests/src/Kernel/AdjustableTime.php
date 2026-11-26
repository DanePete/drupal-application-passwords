<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\Component\Datetime\Time;

/**
 * A clock that tests can move forward.
 */
final class AdjustableTime extends Time {

  /**
   * Seconds added to the real time.
   */
  public static int $offset = 0;

  /**
   * {@inheritdoc}
   */
  public function getRequestTime(): int {
    return parent::getRequestTime() + static::$offset;
  }

  /**
   * {@inheritdoc}
   */
  public function getCurrentTime(): int {
    return parent::getCurrentTime() + static::$offset;
  }

}
