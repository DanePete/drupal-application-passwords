<?php

declare(strict_types=1);

namespace Drupal\application_passwords\EventSubscriber;

use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Ends a request whose application password was refused, with its own error.
 *
 * The refusal is recorded during authentication, before routing, and turned
 * into the response here, once the route's response format is known, so API
 * modules render it in their own format with the WWW-Authenticate challenge:
 * - Straight after routing (priority 31, after the router's 32), for routes
 *   an anonymous user may reach.
 * - On the exception the router throws for routes an anonymous user may not
 *   reach: core checks route access while routing, so the request (left
 *   anonymous) is denied before the request listener runs. That generic 403
 *   is replaced with the refusal, ahead of core's own access-denied handling.
 */
final class AuthenticationFailureSubscriber implements EventSubscriberInterface {

  /**
   * Throws the refusal for routes that let anonymous requests through.
   */
  public function onRequest(RequestEvent $event): void {
    if (!$event->isMainRequest()) {
      return;
    }
    $refusal = $event->getRequest()->attributes->get(ApplicationPasswordAuth::FAILURE_ATTRIBUTE);
    if ($refusal instanceof HttpExceptionInterface) {
      throw $refusal;
    }
  }

  /**
   * Replaces the router's "access denied" with the refusal.
   */
  public function onException(ExceptionEvent $event): void {
    if (!$event->isMainRequest() || !$event->getThrowable() instanceof AccessDeniedHttpException) {
      return;
    }
    $refusal = $event->getRequest()->attributes->get(ApplicationPasswordAuth::FAILURE_ATTRIBUTE);
    if ($refusal instanceof HttpExceptionInterface && $refusal !== $event->getThrowable()) {
      $event->setThrowable($refusal);
    }
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [
      KernelEvents::REQUEST => ['onRequest', 31],
      KernelEvents::EXCEPTION => ['onException', 100],
    ];
  }

}
