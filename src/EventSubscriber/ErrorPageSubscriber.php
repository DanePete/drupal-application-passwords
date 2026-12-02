<?php

declare(strict_types=1);

namespace Drupal\application_passwords\EventSubscriber;

use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\application_passwords\RoutePolicy;
use Drupal\Core\Routing\RouteObjectInterface;
use Drupal\Core\Session\AccountProxyInterface;
use Drupal\Core\Session\AnonymousUserSession;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Routing\Route;

/**
 * Builds error pages for nobody where a password is not accepted.
 *
 * Authentication runs before routing, so a genuine password has already made
 * the request its owner's by the time a route turns it away (an ordinary
 * page, an admin page, a route outside the password's route groups) or no
 * route is found at all. Core then renders the 403 or 404 page for the
 * current user: menus, blocks and toolbar as the owner sees them. That is
 * site UI, which a password must never be a way into, and it would be handed
 * to a password limited to one API as readily as to any other.
 *
 * So before the error is rendered, the request goes back to being anonymous.
 * On routes that do accept the password nothing changes: an error there is
 * still the owner's.
 */
final class ErrorPageSubscriber implements EventSubscriberInterface {

  /**
   * Constructs the subscriber.
   */
  public function __construct(
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
    protected RoutePolicy $routePolicy,
    protected AccountProxyInterface $currentUser,
  ) {}

  /**
   * Makes the request anonymous when its route does not take the password.
   *
   * The password stays on the request: it did authenticate, so the expiry
   * header is still sent and nothing can be managed with it. Only the account
   * the error is rendered for changes.
   */
  public function onException(ExceptionEvent $event): void {
    if (!$event->isMainRequest()) {
      return;
    }
    $current = $this->currentApplicationPassword->get();
    if ($current === NULL || $this->currentUser->isAnonymous()) {
      return;
    }
    $request = $event->getRequest();
    $route = $request->attributes->get(RouteObjectInterface::ROUTE_OBJECT);
    $route_name = $request->attributes->get(RouteObjectInterface::ROUTE_NAME);
    // No route means routing failed: not found, or a method or format the
    // path does not take.
    if ($route instanceof Route && is_string($route_name) && $this->routePolicy->allows($route_name, $route, $current)) {
      return;
    }
    $this->currentUser->setAccount(new AnonymousUserSession());
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // After core has logged the error (50), so the log still names the
    // account, and before anything renders it (-50 and below).
    return [KernelEvents::EXCEPTION => ['onException', 40]];
  }

}
