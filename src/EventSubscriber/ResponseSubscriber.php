<?php

declare(strict_types=1);

namespace Drupal\application_passwords\EventSubscriber;

use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Adds per-request headers that must never be cached with a response.
 *
 * Runs at priority -10, after Dynamic Page Cache has stored the response (7)
 * and after core has set Cache-Control (0), so neither header can be cached
 * and replayed to another client.
 */
final class ResponseSubscriber implements EventSubscriberInterface {

  /**
   * Request attribute set by a page that shows a new password.
   */
  public const NO_STORE_ATTRIBUTE = '_application_passwords_no_store';

  /**
   * Constructs the subscriber.
   */
  public function __construct(
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
  ) {}

  /**
   * Adds the expiry header and, on the reveal page, Cache-Control: no-store.
   */
  public function onResponse(ResponseEvent $event): void {
    if (!$event->isMainRequest()) {
      return;
    }
    $response = $event->getResponse();

    // The page that reveals a new password must not stay in the browser's
    // disk cache or back/forward history.
    if ($event->getRequest()->attributes->get(self::NO_STORE_ATTRIBUTE)) {
      $response->headers->set('Cache-Control', 'no-store, private');
    }

    // Like GitHub's GitHub-Authentication-Token-Expiration, tell API clients
    // when their credential stops working so they can rotate it in time.
    $expires = $this->currentApplicationPassword->get()?->expires;
    if ($expires !== NULL) {
      $response->headers->set('Application-Password-Expires', gmdate('D, d M Y H:i:s \G\M\T', $expires));
    }
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [KernelEvents::RESPONSE => ['onResponse', -10]];
  }

}
