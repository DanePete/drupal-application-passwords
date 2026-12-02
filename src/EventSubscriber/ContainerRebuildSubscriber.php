<?php

declare(strict_types=1);

namespace Drupal\application_passwords\EventSubscriber;

use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\Core\DrupalKernelInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Session\AccountProxyInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Puts the password's account back after a container rebuild.
 *
 * Clearing all caches, or installing a module or a theme, rebuilds the
 * container in the middle of a request. Core carries only the current user's
 * ID over to the new container and loads the user entity from it, with every
 * role the owner has. For the rest of that request role checks would see
 * roles a limited password was never given. (Permission checks stay limited
 * either way: the access policy reads the password from the request.)
 *
 * The request outlives the rebuild, and so does the account kept on it during
 * authentication, so that same account is set again.
 */
final class ContainerRebuildSubscriber implements EventSubscriberInterface {

  /**
   * Constructs the subscriber.
   */
  public function __construct(
    protected RequestStack $requestStack,
    protected AccountProxyInterface $currentUser,
  ) {}

  /**
   * Restores the account the request was authenticated as.
   *
   * Only when the user core is about to restore is the password's owner: an
   * account switched in at the time of the rebuild (cron's anonymous user,
   * say) is left to core.
   */
  public function onContainerRebuilt(): void {
    $account = $this->requestStack->getMainRequest()?->attributes->get(ApplicationPasswordAuth::ACCOUNT_ATTRIBUTE);
    if ($account instanceof AccountInterface && (int) $this->currentUser->id() === (int) $account->id()) {
      $this->currentUser->setAccount($account);
    }
  }

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // Ahead of the language module (255), which reads the current user's
    // preferred language on the same event.
    return [DrupalKernelInterface::CONTAINER_INITIALIZE_SUBREQUEST_FINISHED => ['onContainerRebuilt', 300]];
  }

}
