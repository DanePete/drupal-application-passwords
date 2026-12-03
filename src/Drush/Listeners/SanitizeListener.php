<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Drush\Listeners;

use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\Core\Cache\CacheTagsInvalidatorInterface;
use Drupal\Core\Database\Connection;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Flood\FloodInterface;
use Drupal\Core\Flood\PrefixFloodInterface;
use Drush\Commands\AutowireTrait;
use Drush\Event\SanitizeConfirmsEvent;
use Symfony\Component\Console\Event\ConsoleTerminateEvent;
use Symfony\Component\Console\Output\ConsoleOutputInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

/**
 * Removes the personal data this module stores, on "drush sql:sanitize".
 *
 * Two things hold a client's IP address, which is personal data:
 * - the last-used address of each password;
 * - the failed attempts counted per address for flood control.
 * Both are erased. Everything else is kept, so the passwords of a sanitized
 * copy go on working as they did:
 * - names, scopes, dates and creators describe the passwords, not anyone's
 *   activity (the module records no user agent or other request data);
 * - IP limits are kept on purpose: they restrict a password, and erasing
 *   them would widen it.
 * The names and email addresses of the accounts are sanitized by Drush's own
 * user table plugin.
 *
 * A Drush listener, as Drush 13.7 and later recommend for sql:sanitize
 * plugins: older Drush versions do not discover it, and sanitize without it.
 */
#[AsEventListener(method: 'onConfirms')]
#[AsEventListener(method: 'onTerminate')]
final class SanitizeListener {

  use AutowireTrait;

  /**
   * Passwords whose cache tags are invalidated per batch.
   */
  protected const CHUNK_SIZE = 500;

  /**
   * Constructs the listener.
   */
  public function __construct(
    protected Connection $database,
    protected EntityTypeManagerInterface $entityTypeManager,
    protected CacheTagsInvalidatorInterface $cacheTagsInvalidator,
    protected FloodInterface $flood,
  ) {}

  /**
   * Says what will be erased, before sql:sanitize asks for confirmation.
   */
  public function onConfirms(SanitizeConfirmsEvent $event): void {
    $event->addMessage(dt('Erase the last-used IP addresses of application passwords, and the failed attempts counted per IP address.'));
  }

  /**
   * Erases the data once sql:sanitize has run and was confirmed.
   */
  public function onTerminate(ConsoleTerminateEvent $event): void {
    if ($event->getCommand()?->getName() !== 'sql:sanitize' || $event->getExitCode() !== 0) {
      return;
    }
    $this->sanitize();
    $output = $event->getOutput();
    $output = $output instanceof ConsoleOutputInterface ? $output->getErrorOutput() : $output;
    $output->writeln(dt('Application passwords: last-used IP addresses and failed attempts per IP address erased.'));
  }

  /**
   * Erases last-used IP addresses and the failures counted per address.
   */
  public function sanitize(): void {
    $ids = array_map('intval', $this->database->select('application_password', 'ap')
      ->fields('ap', ['id'])
      ->isNotNull('last_used_ip')
      ->execute()
      ?->fetchCol() ?? []);
    $this->database->update('application_password')
      ->fields(['last_used_ip' => NULL])
      ->isNotNull('last_used_ip')
      ->execute();
    // Written behind the entity API, so caches holding a rendering of these
    // passwords are invalidated, as cron does when it erases addresses.
    $this->entityTypeManager->getStorage('application_password')->resetCache();
    foreach (array_chunk($ids, static::CHUNK_SIZE) as $chunk) {
      $this->cacheTagsInvalidator->invalidateTags(array_map(static fn (int $id): string => 'application_password:' . $id, $chunk));
    }

    if ($this->flood instanceof PrefixFloodInterface) {
      $this->flood->clearByPrefix(ApplicationPasswordAuth::FLOOD_EVENT, 'ip');
    }
  }

}
