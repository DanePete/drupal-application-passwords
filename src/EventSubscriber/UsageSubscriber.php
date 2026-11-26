<?php

declare(strict_types=1);

namespace Drupal\application_passwords\EventSubscriber;

use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\TerminateEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Records that a password was used, once the response has gone out.
 *
 * Only requests that ended in success count, so "last used" never shows a
 * request the route refused. Recording happens after the response is sent,
 * so the client does not wait for the write.
 */
final class UsageSubscriber implements EventSubscriberInterface {

  /**
   * Constructs the subscriber.
   */
  public function __construct(
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
    protected ApplicationPasswordManagerInterface $manager,
  ) {}

  /**
   * Records use of the password that authenticated a successful request.
   */
  public function onTerminate(TerminateEvent $event): void {
    $current = $this->currentApplicationPassword->get();
    if ($current === NULL || $event->getResponse()->getStatusCode() >= 400) {
      return;
    }
    $application_password = $this->manager->findBySelector($current->selector);
    if ($application_password !== NULL) {
      $this->manager->recordUse($application_password, $event->getRequest()->getClientIp());
    }
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [KernelEvents::TERMINATE => ['onTerminate']];
  }

}
