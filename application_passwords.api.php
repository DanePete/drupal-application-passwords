<?php

/**
 * @file
 * Documents the extension points of Application Passwords.
 *
 * The module defines no hooks. It dispatches Symfony events, named in
 * \Drupal\application_passwords\Event\ApplicationPasswordEvents, and offers
 * the provenance service
 * \Drupal\application_passwords\CurrentApplicationPasswordInterface.
 *
 * Refusing a password for an organization-wide rule, with an event
 * subscriber registered in a module's services.yml:
 *
 * @code
 * use Drupal\application_passwords\Event\ApplicationPasswordAuthenticatedEvent;
 * use Drupal\application_passwords\Event\ApplicationPasswordEvents;
 * use Symfony\Component\EventDispatcher\EventSubscriberInterface;
 *
 * final class FreezeSubscriber implements EventSubscriberInterface {
 *
 *   public static function getSubscribedEvents(): array {
 *     return [ApplicationPasswordEvents::AUTHENTICATED => 'onAuthenticated'];
 *   }
 *
 *   public function onAuthenticated(ApplicationPasswordAuthenticatedEvent $event): void {
 *     // Runs on every authenticated API request: keep it cheap.
 *     if (\Drupal::state()->get('acme.change_freeze') && !$event->getRequest()->isMethodSafe()) {
 *       $event->deny('change freeze');
 *     }
 *   }
 *
 * }
 * @endcode
 *
 * Alerting on a burst of failures:
 *
 * @code
 * public function onFailure(ApplicationPasswordAuthenticationFailedEvent $event): void {
 *   if ($event->getReason() === ApplicationPasswordEvents::FAILURE_INVALID) {
 *     \Drupal::service('acme.metrics')->increment('application_password.invalid');
 *   }
 * }
 * @endcode
 *
 * Mirroring revocations to an external audit trail:
 *
 * @code
 * public function onRevoked(ApplicationPasswordRevokedEvent $event): void {
 *   $password = $event->getApplicationPassword();
 *   \Drupal::service('acme.audit')->record('revoked', [
 *     'credential' => $password->uuid(),
 *     'reason' => $event->getReason(),
 *   ]);
 * }
 * @endcode
 *
 * Recording which application acted, apart from the user it acted as, for
 * example in an MCP Server tool or a Tool API plugin:
 *
 * @code
 * $current = \Drupal::service(CurrentApplicationPasswordInterface::class)->get();
 * $record = [
 *   'executor_uid' => (int) \Drupal::currentUser()->id(),
 *   'credential' => $current?->toProvenance(),
 * ];
 * @endcode
 *
 * Creating a password in code; the plain text is returned only here:
 *
 * @code
 * $new = \Drupal::service(ApplicationPasswordManagerInterface::class)->create($account, 'Northwind sync', [
 *   'expires' => \Drupal::time()->getCurrentTime() + 30 * 86400,
 *   'route_groups' => ['jsonapi'],
 *   'permissions' => ['access content'],
 *   'allowed_ips' => ['203.0.113.0/24'],
 * ]);
 * $password = $new->getPassword();
 * @endcode
 */
