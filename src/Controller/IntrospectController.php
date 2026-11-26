<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Controller;

use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\DependencyInjection\AutowireTrait;
use Drupal\Core\DependencyInjection\ContainerInjectionInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Lets an API client inspect or revoke the password it authenticated with.
 *
 * GET describes the password; DELETE revokes it, so a CI job can clean up
 * after itself. Any valid password may call it, whatever its route groups.
 */
final class IntrospectController implements ContainerInjectionInterface {

  use AutowireTrait;

  /**
   * Constructs the controller.
   */
  public function __construct(
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
    protected ApplicationPasswordManagerInterface $manager,
  ) {}

  /**
   * Allows only requests authenticated with an application password.
   */
  public function access(): AccessResultInterface {
    return AccessResult::allowedIf($this->currentApplicationPassword->get() !== NULL)
      ->setCacheMaxAge(0);
  }

  /**
   * Describes or revokes the current application password.
   */
  public function handle(Request $request): Response {
    $current = $this->currentApplicationPassword->get();
    $entity = $current ? $this->manager->findBySelector($current->selector) : NULL;
    if ($current === NULL || $entity === NULL) {
      return new JsonResponse(['message' => 'Not authenticated with an application password.'], Response::HTTP_UNAUTHORIZED);
    }

    if ($request->isMethod('DELETE')) {
      $this->manager->revoke($entity, ApplicationPasswordEvents::REASON_SELF);
      $response = new Response('', Response::HTTP_NO_CONTENT);
    }
    else {
      $owner = $entity->getOwnerAccount();
      $date = static fn (?int $timestamp): ?string => $timestamp === NULL ? NULL : gmdate(DATE_ATOM, $timestamp);
      $response = new JsonResponse([
        'id' => (int) $entity->id(),
        'uuid' => $entity->uuid(),
        'name' => $entity->label(),
        'identifier' => Token::displayIdentifier($entity->getSelector()),
        'user' => [
          'id' => (int) $entity->getOwnerId(),
          'name' => $owner?->getAccountName(),
        ],
        'created' => $date($entity->getCreatedTime()),
        'expires' => $date($entity->getExpiry()),
        'last_used' => $date($entity->getLastUsedTime()),
        // NULL means "not limited", which an empty list would not say.
        'created_by' => $entity->getCreatorId() === NULL ? NULL : [
          'id' => $entity->getCreatorId(),
          'name' => $entity->getCreator()?->getAccountName(),
        ],
        'route_groups' => $entity->getRouteGroups() ?: NULL,
        'roles' => $entity->getScopedRoles() ?: NULL,
        'effective_roles' => $current->getEffectiveRoles(),
        'permissions' => $entity->getScopedPermissions() ?: NULL,
        'allowed_ips' => $entity->getAllowedIps() ?: NULL,
        'scheme' => $current->scheme,
      ]);
    }
    $response->headers->set('Cache-Control', 'no-store, private');
    return $response;
  }

}
