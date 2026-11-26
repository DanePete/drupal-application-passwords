<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\views\EntityViewsData;

/**
 * Views data for application passwords, without the secret hash.
 *
 * Sites can build their own reports (for example "passwords unused for 90
 * days") from the remaining fields. Field access forbids the hash too; leaving
 * it out of Views as well means no view can be configured to show it.
 */
class ApplicationPasswordViewsData extends EntityViewsData {

  /**
   * {@inheritdoc}
   *
   * @return array<string, mixed>
   *   The Views data.
   */
  public function getViewsData(): array {
    $data = parent::getViewsData();
    unset($data['application_password']['secret_hash']);
    return $data;
  }

}
