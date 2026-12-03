<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Entity;

use Drupal\application_passwords\ApplicationPasswordAccessControlHandler;
use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\ApplicationPasswordListBuilder;
use Drupal\application_passwords\ApplicationPasswordStorageSchema;
use Drupal\application_passwords\ApplicationPasswordViewsData;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\Form\ApplicationPasswordRevokeForm;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Entity\Attribute\ContentEntityType;
use Drupal\Core\Entity\ContentEntityBase;
use Drupal\Core\Entity\EntityTypeInterface;
use Drupal\Core\Field\BaseFieldDefinition;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\user\EntityOwnerTrait;
use Drupal\user\UserInterface;

/**
 * Defines the application password entity.
 *
 * It is internal so JSON:API and REST never expose it: an application
 * password must not be able to mint or list other application passwords.
 */
#[ContentEntityType(
  id: 'application_password',
  label: new TranslatableMarkup('Application password'),
  label_collection: new TranslatableMarkup('Application passwords'),
  label_singular: new TranslatableMarkup('application password'),
  label_plural: new TranslatableMarkup('application passwords'),
  entity_keys: [
    'id' => 'id',
    'uuid' => 'uuid',
    'label' => 'label',
    'owner' => 'uid',
  ],
  handlers: [
    'storage_schema' => ApplicationPasswordStorageSchema::class,
    'access' => ApplicationPasswordAccessControlHandler::class,
    'list_builder' => ApplicationPasswordListBuilder::class,
    'views_data' => ApplicationPasswordViewsData::class,
    'form' => [
      'delete' => ApplicationPasswordRevokeForm::class,
    ],
  ],
  links: [
    'delete-form' => '/user/{user}/application-passwords/{application_password}/revoke',
    'collection' => '/admin/people/application-passwords',
  ],
  admin_permission: 'revoke any application password',
  base_table: 'application_password',
  internal: TRUE,
  label_count: [
    'singular' => '@count application password',
    'plural' => '@count application passwords',
  ],
)]
class ApplicationPassword extends ContentEntityBase implements ApplicationPasswordInterface {

  // The trait's methods have no native return types, which Drupal 12 reports
  // as a deprecation in every class that uses it; the methods below add them
  // and keep the trait's behavior.
  use EntityOwnerTrait {
    getOwner as private traitGetOwner;
    setOwner as private traitSetOwner;
    getOwnerId as private traitGetOwnerId;
    setOwnerId as private traitSetOwnerId;
  }

  /**
   * Why the password is being revoked; not stored.
   */
  protected string $revocationReason = ApplicationPasswordEvents::REASON_DELETED;

  /**
   * {@inheritdoc}
   */
  public static function baseFieldDefinitions(EntityTypeInterface $entity_type): array {
    $fields = parent::baseFieldDefinitions($entity_type);
    $owner_fields = static::ownerBaseFieldDefinitions($entity_type);
    $owner_fields['uid']
      ->setLabel(new TranslatableMarkup('User'))
      ->setDescription(new TranslatableMarkup('The account this application password authenticates as.'))
      ->setRequired(TRUE);
    $fields += $owner_fields;

    $fields['label'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Name'))
      ->setDescription(new TranslatableMarkup('A name that says which application or device uses the password.'))
      ->setRequired(TRUE)
      ->setSetting('max_length', 128);

    $fields['selector'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Selector'))
      ->setDescription(new TranslatableMarkup('The public part of the password, used to look it up.'))
      ->setRequired(TRUE)
      ->setSetting('max_length', Token::SELECTOR_LENGTH)
      ->setSetting('is_ascii', TRUE)
      ->setSetting('case_sensitive', TRUE);

    $fields['secret_hash'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Secret hash'))
      ->setDescription(new TranslatableMarkup('A hash of the secret part of the password.'))
      ->setRequired(TRUE)
      ->setSetting('max_length', 128)
      ->setSetting('is_ascii', TRUE)
      ->setSetting('case_sensitive', TRUE);

    $fields['route_groups'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Route groups'))
      ->setDescription(new TranslatableMarkup('The APIs the password is limited to. Empty means not limited by route group.'))
      ->setCardinality(BaseFieldDefinition::CARDINALITY_UNLIMITED)
      ->setSetting('max_length', 32)
      ->setSetting('is_ascii', TRUE);

    $fields['permissions'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Permissions'))
      ->setDescription(new TranslatableMarkup("The permissions the password is limited to. Empty means all of the owner's permissions."))
      ->setCardinality(BaseFieldDefinition::CARDINALITY_UNLIMITED)
      ->setSetting('max_length', 255);

    $fields['roles'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Roles'))
      ->setDescription(new TranslatableMarkup("The owner's roles the password may act with. Empty means not limited by role."))
      ->setCardinality(BaseFieldDefinition::CARDINALITY_UNLIMITED)
      ->setSetting('max_length', 64)
      ->setSetting('is_ascii', TRUE);

    $fields['created_by'] = BaseFieldDefinition::create('entity_reference')
      ->setLabel(new TranslatableMarkup('Created by'))
      ->setDescription(new TranslatableMarkup('The account that created the password. Empty for passwords created from the command line.'))
      ->setSetting('target_type', 'user');

    // User IDs can be reused when rows are removed behind the entity API (a
    // direct delete, a migration rolled back and run again). The UUIDs make
    // sure the owner and creator are still the accounts the password was
    // made for and by.
    $fields['owner_uuid'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Owner UUID'))
      ->setDescription(new TranslatableMarkup('The UUID of the account the password was made for.'))
      ->setSetting('max_length', 128)
      ->setSetting('is_ascii', TRUE);

    $fields['creator_uuid'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Creator UUID'))
      ->setDescription(new TranslatableMarkup('The UUID of the account that created the password, if any.'))
      ->setSetting('max_length', 128)
      ->setSetting('is_ascii', TRUE);

    $fields['allowed_ips'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Allowed IP addresses'))
      ->setDescription(new TranslatableMarkup('IP addresses and CIDR ranges the password may be used from. Empty means any.'))
      ->setCardinality(BaseFieldDefinition::CARDINALITY_UNLIMITED)
      ->setSetting('max_length', 64)
      ->setSetting('is_ascii', TRUE);

    $fields['created'] = BaseFieldDefinition::create('created')
      ->setLabel(new TranslatableMarkup('Created'));

    $fields['expires'] = BaseFieldDefinition::create('timestamp')
      ->setLabel(new TranslatableMarkup('Expires'))
      ->setDescription(new TranslatableMarkup('When the password stops working. Empty means it does not expire.'));

    $fields['last_used'] = BaseFieldDefinition::create('timestamp')
      ->setLabel(new TranslatableMarkup('Last used'));

    $fields['last_used_ip'] = BaseFieldDefinition::create('string')
      ->setLabel(new TranslatableMarkup('Last used from'))
      ->setSetting('max_length', 45)
      ->setSetting('is_ascii', TRUE);

    return $fields;
  }

  /**
   * {@inheritdoc}
   *
   * NULL when the owner field is empty or names an account that no longer
   * exists, as with the trait.
   */
  public function getOwner(): ?UserInterface {
    return $this->traitGetOwner();
  }

  /**
   * {@inheritdoc}
   */
  public function setOwner(UserInterface $account): static {
    return $this->traitSetOwner($account);
  }

  /**
   * {@inheritdoc}
   */
  public function getOwnerId(): ?int {
    // Storage hands back IDs as strings; the interface promises int|null.
    $id = $this->traitGetOwnerId();
    return $id === NULL ? NULL : (int) $id;
  }

  /**
   * {@inheritdoc}
   */
  public function setOwnerId($uid): static {
    return $this->traitSetOwnerId($uid);
  }

  /**
   * {@inheritdoc}
   */
  public function getOwnerAccount(): ?UserInterface {
    return $this->loadAccount($this->get('uid')->target_id, $this->get('owner_uuid')->value);
  }

  /**
   * {@inheritdoc}
   */
  public function getSelector(): string {
    return (string) $this->get('selector')->value;
  }

  /**
   * {@inheritdoc}
   */
  public function getDisplayIdentifier(): string {
    return Token::displayIdentifier($this->getSelector());
  }

  /**
   * {@inheritdoc}
   */
  public function getSecretHash(): string {
    return (string) $this->get('secret_hash')->value;
  }

  /**
   * {@inheritdoc}
   */
  public function getRouteGroups(): array {
    return $this->getStringValues('route_groups');
  }

  /**
   * {@inheritdoc}
   */
  public function getScopedPermissions(): array {
    return $this->getStringValues('permissions');
  }

  /**
   * {@inheritdoc}
   */
  public function hasPermissionScope(): bool {
    return $this->getScopedPermissions() !== [];
  }

  /**
   * {@inheritdoc}
   */
  public function getScopedRoles(): array {
    return $this->getStringValues('roles');
  }

  /**
   * {@inheritdoc}
   */
  public function hasRoleScope(): bool {
    return $this->getScopedRoles() !== [];
  }

  /**
   * {@inheritdoc}
   */
  public function getCreator(): ?UserInterface {
    return $this->loadAccount($this->get('created_by')->target_id, $this->get('creator_uuid')->value);
  }

  /**
   * Loads an account through its storage.
   *
   * Not through the reference field's "entity" property: that keeps the
   * object it first loaded for as long as this entity is cached, so roles
   * changed and saved since would go unseen. The storage's own cache is reset
   * whenever the account is saved.
   *
   * The account must also have the UUID recorded when the password was made:
   * a reused user ID is another account. A missing UUID fails closed.
   */
  protected function loadAccount(mixed $id, mixed $uuid): ?UserInterface {
    if (!$id || !is_string($uuid) || $uuid === '') {
      return NULL;
    }
    $account = $this->entityTypeManager()->getStorage('user')->load($id);
    return $account instanceof UserInterface && hash_equals($uuid, (string) $account->uuid()) ? $account : NULL;
  }

  /**
   * {@inheritdoc}
   */
  public function getCreatorId(): ?int {
    $value = $this->get('created_by')->target_id;
    return $value ? (int) $value : NULL;
  }

  /**
   * {@inheritdoc}
   */
  public function getAllowedIps(): array {
    return $this->getStringValues('allowed_ips');
  }

  /**
   * {@inheritdoc}
   */
  public function getCreatedTime(): int {
    return (int) $this->get('created')->value;
  }

  /**
   * {@inheritdoc}
   */
  public function getExpiry(): ?int {
    $value = $this->get('expires')->value;
    return $value === NULL || $value === '' ? NULL : (int) $value;
  }

  /**
   * {@inheritdoc}
   */
  public function isExpired(int $now): bool {
    $expiry = $this->getExpiry();
    return $expiry !== NULL && $expiry <= $now;
  }

  /**
   * {@inheritdoc}
   */
  public function getLastUsedTime(): ?int {
    $value = $this->get('last_used')->value;
    return $value === NULL || $value === '' ? NULL : (int) $value;
  }

  /**
   * {@inheritdoc}
   */
  public function getLastUsedIp(): ?string {
    $value = $this->get('last_used_ip')->value;
    return $value === NULL || $value === '' ? NULL : (string) $value;
  }

  /**
   * {@inheritdoc}
   */
  public function setRevocationReason(string $reason): static {
    $this->revocationReason = $reason;
    return $this;
  }

  /**
   * {@inheritdoc}
   */
  public function getRevocationReason(): string {
    return $this->revocationReason;
  }

  /**
   * {@inheritdoc}
   *
   * @return array<string, mixed>
   *   The route parameters.
   */
  protected function urlRouteParameters($rel): array {
    $parameters = parent::urlRouteParameters($rel);
    // The revoke form lives under the owner's account, like core's user tabs.
    if ($rel === 'delete-form') {
      $parameters['user'] = $this->getOwnerId();
    }
    return $parameters;
  }

  /**
   * Returns the non-empty string values of a multi-value field.
   *
   * @return string[]
   *   The values, in delta order.
   */
  protected function getStringValues(string $field_name): array {
    $values = [];
    foreach ($this->get($field_name)->getValue() as $item) {
      $value = (string) ($item['value'] ?? '');
      if ($value !== '') {
        $values[] = $value;
      }
    }
    return $values;
  }

}
