<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Entity\EntityAccessControlHandler;
use Drupal\Core\Entity\EntityHandlerInterface;
use Drupal\Core\Entity\EntityInterface;
use Drupal\Core\Entity\EntityTypeInterface;
use Drupal\Core\Field\FieldDefinitionInterface;
use Drupal\Core\Field\FieldItemListInterface;
use Drupal\Core\Session\AccountInterface;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Access control for application passwords.
 *
 * Owners with "use application passwords" may view and revoke their own;
 * "revoke any application password" may view and revoke anyone's. Nobody may
 * edit one, and a request authenticated with an application password may not
 * create, view or revoke any, so a leaked password cannot mint successors.
 */
class ApplicationPasswordAccessControlHandler extends EntityAccessControlHandler implements EntityHandlerInterface {

  /**
   * Constructs the access control handler.
   */
  public function __construct(
    EntityTypeInterface $entity_type,
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
  ) {
    parent::__construct($entity_type);
  }

  /**
   * {@inheritdoc}
   */
  public static function createInstance(ContainerInterface $container, EntityTypeInterface $entity_type): static {
    return new static($entity_type, $container->get(CurrentApplicationPasswordInterface::class));
  }

  /**
   * {@inheritdoc}
   */
  protected function checkAccess(EntityInterface $entity, $operation, AccountInterface $account): AccessResultInterface {
    if ($forbidden = $this->forbidUnderApplicationPassword()) {
      return $forbidden;
    }
    assert($entity instanceof ApplicationPasswordInterface);

    switch ($operation) {
      case 'view':
      case 'delete':
        if ($account->hasPermission('revoke any application password')) {
          return AccessResult::allowed()->cachePerPermissions();
        }
        $is_owner = (int) $entity->getOwnerId() === (int) $account->id();
        return AccessResult::allowedIf($is_owner && $account->hasPermission('use application passwords'))
          ->cachePerPermissions()
          ->cachePerUser()
          ->addCacheableDependency($entity);

      case 'update':
        return AccessResult::forbidden('Application passwords cannot be edited. Create a new one and revoke the old one.');
    }

    return AccessResult::neutral();
  }

  /**
   * {@inheritdoc}
   *
   * @param \Drupal\Core\Session\AccountInterface $account
   *   The account.
   * @param array<string, mixed> $context
   *   The create context.
   * @param string|null $entity_bundle
   *   The bundle, unused.
   */
  protected function checkCreateAccess(AccountInterface $account, array $context, $entity_bundle = NULL): AccessResultInterface {
    if ($forbidden = $this->forbidUnderApplicationPassword()) {
      return $forbidden;
    }
    return AccessResult::allowedIfHasPermissions($account, [
      'use application passwords',
      'create application passwords for other accounts',
    ], 'OR');
  }

  /**
   * {@inheritdoc}
   *
   * @param string $operation
   *   The operation.
   * @param \Drupal\Core\Field\FieldDefinitionInterface $field_definition
   *   The field definition.
   * @param \Drupal\Core\Session\AccountInterface $account
   *   The account.
   * @param \Drupal\Core\Field\FieldItemListInterface<\Drupal\Core\Field\FieldItemInterface>|null $items
   *   The field values.
   */
  protected function checkFieldAccess($operation, FieldDefinitionInterface $field_definition, AccountInterface $account, ?FieldItemListInterface $items = NULL): AccessResultInterface {
    if ($field_definition->getName() === 'secret_hash') {
      return AccessResult::forbidden('The secret hash is never shown or edited.');
    }
    return parent::checkFieldAccess($operation, $field_definition, $account, $items);
  }

  /**
   * Forbids access when the current request used an application password.
   *
   * Not cacheable: the same account gets a different answer with its session.
   */
  protected function forbidUnderApplicationPassword(): ?AccessResultInterface {
    if ($this->currentApplicationPassword->get() === NULL) {
      return NULL;
    }
    return AccessResult::forbidden('Application passwords cannot be managed with an application password.')
      ->setCacheMaxAge(0);
  }

}
