<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\application_passwords\Event\ApplicationPasswordCreatedEvent;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\Token\Token;
use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Cache\CacheTagsInvalidatorInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Database\Connection;
use Drupal\Core\Entity\EntityStorageInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Entity\Query\QueryInterface;
use Drupal\Core\Mail\MailManagerInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\user\PermissionHandlerInterface;
use Drupal\user\UserInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

/**
 * Creates, finds, records and revokes application passwords.
 */
class ApplicationPasswordManager implements ApplicationPasswordManagerInterface {

  use StringTranslationTrait;

  /**
   * Deletes are done in chunks of this size to bound memory.
   */
  protected const CHUNK_SIZE = 50;

  /**
   * The latest expiry that can be stored: 19 January 2038, 03:14:07 UTC.
   *
   * Core keeps timestamp fields in a signed 32-bit integer column on MySQL,
   * MariaDB and PostgreSQL. A later expiry fails in the database when the
   * password is saved (SQLite alone stores it), so it is refused here with
   * a message instead.
   */
  protected const MAX_EXPIRY = 2147483647;

  /**
   * Constructs the manager.
   */
  public function __construct(
    protected EntityTypeManagerInterface $entityTypeManager,
    protected ConfigFactoryInterface $configFactory,
    protected Connection $database,
    protected TimeInterface $time,
    protected EventDispatcherInterface $eventDispatcher,
    protected CacheTagsInvalidatorInterface $cacheTagsInvalidator,
    protected PermissionHandlerInterface $permissionHandler,
    protected MailManagerInterface $mailManager,
    #[Autowire(service: 'logger.channel.application_passwords')]
    protected LoggerInterface $logger,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function validate(UserInterface $owner, string $label, array $options = [], ?AccountInterface $creator = NULL): array {
    $errors = [];
    $config = $this->configFactory->get('application_passwords.settings');
    $now = $this->time->getCurrentTime();
    $for_other = $this->isForOther($owner, $creator);
    // Only a creating account is capped; the command line is trusted.
    $capped = $creator !== NULL && $for_other;

    if ($owner->isAnonymous() || $owner->isBlocked()) {
      $errors[''] = $this->t('Application passwords can only be created for active accounts.');
    }
    if ($capped && !$creator->hasPermission('create application passwords for other accounts')) {
      $errors[''] = $this->t('You may only create application passwords for your own account.');
    }

    $label = trim($label);
    if ($label === '') {
      $errors['label'] = $this->t('Enter a name for the application password.');
    }
    elseif (mb_strlen($label) > 128) {
      $errors['label'] = $this->t('The name must be 128 characters or fewer.');
    }
    else {
      // Expired passwords no longer block their name: they only stay listed
      // until cron deletes them.
      foreach ($this->loadForUser((int) $owner->id()) as $existing) {
        if (!$existing->isExpired($now) && mb_strtolower((string) $existing->label()) === mb_strtolower($label)) {
          $errors['label'] = $this->t('This account already has an application password named %label.', ['%label' => $label]);
          break;
        }
      }
    }

    $max = (int) $config->get('max_per_user');
    if (!isset($errors['']) && $this->countActiveForUser((int) $owner->id()) >= $max) {
      $errors[''] = $this->formatPlural($max,
        'This account already has the maximum of 1 application password. Revoke it first.',
        'This account already has the maximum of @count application passwords. Revoke one first.');
    }

    $expires = $options['expires'] ?? NULL;
    $max_lifetime = (int) $config->get('max_lifetime');
    if ($expires !== NULL && $expires <= $now) {
      $errors['expires'] = $this->t('The expiry must be in the future.');
    }
    elseif ($expires !== NULL && $expires > static::MAX_EXPIRY) {
      // The 17th is the last day that ends in time in every time zone.
      $errors['expires'] = $this->t('The expiry is too far in the future. Choose a date before 18 January 2038.');
    }
    elseif ($max_lifetime > 0 && ($expires === NULL || $expires > $now + $max_lifetime)) {
      $errors['expires'] = $this->formatPlural((int) ceil($max_lifetime / 86400),
        'Application passwords on this site must expire within 1 day.',
        'Application passwords on this site must expire within @count days.');
    }

    $groups = array_keys($config->get('route_groups') ?? []);
    $unknown = array_diff($options['route_groups'] ?? [], $groups);
    if ($unknown) {
      $errors['route_groups'] = $this->t('Unknown route groups: %groups.', ['%groups' => implode(', ', $unknown)]);
    }

    $grantable = $this->getGrantablePermissions($owner, $creator);
    $not_held = array_diff($options['permissions'] ?? [], array_keys($grantable));
    if ($not_held) {
      $errors['permissions'] = $capped
        ? $this->t('A password for another account can only be limited to permissions both you and the account have. Not available: %permissions.', ['%permissions' => implode(', ', $not_held)])
        : $this->t('An application password can only be limited to permissions its owner has. Not available: %permissions.', ['%permissions' => implode(', ', $not_held)]);
    }
    elseif ($capped && ($options['permissions'] ?? []) === [] && $grantable === []) {
      $errors['permissions'] = $this->t('You and this account have no permissions in common, so there is nothing to grant.');
    }

    $grantable_roles = $this->getGrantableRoles($owner, $creator);
    $not_held_roles = array_diff($options['roles'] ?? [], array_keys($grantable_roles));
    if ($not_held_roles) {
      $errors['roles'] = $capped
        ? $this->t('A password for another account can only act with roles both you and the account have. Not available: %roles.', ['%roles' => implode(', ', $not_held_roles)])
        : $this->t('An application password can only act with roles its owner has. Not available: %roles.', ['%roles' => implode(', ', $not_held_roles)]);
    }

    $invalid = array_filter($options['allowed_ips'] ?? [], static fn (string $range): bool => !IpRange::isValid($range));
    if ($invalid) {
      $errors['allowed_ips'] = $this->t('These are not IP addresses or CIDR ranges: %ranges.', ['%ranges' => implode(', ', $invalid)]);
    }

    return $errors;
  }

  /**
   * {@inheritdoc}
   */
  public function create(UserInterface $owner, string $label, array $options = [], ?AccountInterface $creator = NULL): NewApplicationPassword {
    if ($errors = $this->validate($owner, $label, $options, $creator)) {
      throw new \InvalidArgumentException(implode(' ', array_map('strval', $errors)));
    }

    // A creator acting for someone else can never hand over more than they
    // hold. "All permissions" becomes an explicit list of what both hold
    // now, so the password cannot grow if the owner gains permissions later.
    $permissions = array_values(array_unique($options['permissions'] ?? []));
    if ($creator !== NULL && $this->isForOther($owner, $creator) && $permissions === []) {
      $permissions = array_keys($this->getGrantablePermissions($owner, $creator));
    }

    // A selector collision is about one in 10^21 at a million passwords; the
    // unique key would reject one anyway, so a few retries are enough.
    $attempts = 0;
    do {
      $token = Token::generate();
    } while ($this->findBySelector($token->selector) !== NULL && ++$attempts < 5);

    /** @var \Drupal\application_passwords\ApplicationPasswordInterface $entity */
    $entity = $this->getStorage()->create([
      'uid' => $owner->id(),
      'label' => trim($label),
      'selector' => $token->selector,
      'secret_hash' => $token->hash(),
      'route_groups' => array_values(array_unique($options['route_groups'] ?? [])),
      'permissions' => $permissions,
      'roles' => array_values(array_unique($options['roles'] ?? [])),
      'allowed_ips' => array_values(array_unique($options['allowed_ips'] ?? [])),
      'expires' => $options['expires'] ?? NULL,
      'created_by' => $creator?->id(),
      'owner_uuid' => $owner->uuid(),
      'creator_uuid' => $creator === NULL ? NULL : $this->loadUser((int) $creator->id())?->uuid(),
    ]);
    $entity->save();

    $this->eventDispatcher->dispatch(new ApplicationPasswordCreatedEvent($entity), ApplicationPasswordEvents::CREATED);
    $this->logger->info('Application password @id created.', ['@id' => $entity->id()]);

    $notify = $options['notify'] ?? (bool) $this->configFactory->get('application_passwords.settings')->get('notify_owner');
    if ($notify && $this->isForOther($owner, $creator) && $owner->getEmail()) {
      $this->mailManager->mail('application_passwords', 'created_for_you', (string) $owner->getEmail(), $owner->getPreferredLangcode(), [
        'application_password' => $entity,
        'owner' => $owner,
        'creator' => $creator,
      ]);
    }

    return new NewApplicationPassword($entity, $token->toString());
  }

  /**
   * {@inheritdoc}
   */
  public function findByToken(#[\SensitiveParameter] string $token): ?ApplicationPasswordInterface {
    $parsed = Token::parse($token);
    if ($parsed === NULL) {
      return NULL;
    }
    $entity = $this->findBySelector($parsed->selector);
    if ($entity === NULL || !$parsed->matches($entity->getSecretHash())) {
      return NULL;
    }
    return $entity;
  }

  /**
   * {@inheritdoc}
   */
  public function checkToken(Token $token): array {
    if (!Token::isSelector($token->selector)) {
      return ['id' => NULL, 'genuine' => FALSE];
    }
    // One query whatever the answer, and no entity load until the secret
    // matches: a wrong secret for a real password then costs what a made-up
    // one does, and its timing does not tell that the identifier exists.
    $row = $this->database->select('application_password', 'ap')
      ->fields('ap', ['id', 'selector', 'secret_hash'])
      ->condition('selector', $token->selector)
      ->range(0, 1)
      ->execute()
      ?->fetchAssoc();
    // Guard against a case-insensitive collation on an unusual database.
    if (!$row || !hash_equals((string) $row['selector'], $token->selector)) {
      return ['id' => NULL, 'genuine' => FALSE];
    }
    return ['id' => (int) $row['id'], 'genuine' => $token->matches((string) $row['secret_hash'])];
  }

  /**
   * {@inheritdoc}
   */
  public function load(int $id): ?ApplicationPasswordInterface {
    $entity = $this->getStorage()->load($id);
    return $entity instanceof ApplicationPasswordInterface ? $entity : NULL;
  }

  /**
   * {@inheritdoc}
   */
  public function findBySelector(string $selector): ?ApplicationPasswordInterface {
    if (!Token::isSelector($selector)) {
      return NULL;
    }
    $ids = $this->getStorage()->getQuery()
      ->accessCheck(FALSE)
      ->condition('selector', $selector)
      ->range(0, 1)
      ->execute();
    if (!$ids) {
      return NULL;
    }
    $entity = $this->getStorage()->load(reset($ids));
    // Guard against a case-insensitive collation on an unusual database.
    return $entity instanceof ApplicationPasswordInterface && hash_equals($entity->getSelector(), $selector) ? $entity : NULL;
  }

  /**
   * {@inheritdoc}
   */
  public function loadForUser(int $uid): array {
    $ids = $this->getStorage()->getQuery()
      ->accessCheck(FALSE)
      ->condition('uid', $uid)
      ->sort('created', 'DESC')
      ->sort('id', 'DESC')
      ->range(0, 1000)
      ->execute();
    /** @var \Drupal\application_passwords\ApplicationPasswordInterface[] */
    return $ids ? $this->getStorage()->loadMultiple($ids) : [];
  }

  /**
   * {@inheritdoc}
   */
  public function countForUser(int $uid): int {
    return (int) $this->getStorage()->getQuery()
      ->accessCheck(FALSE)
      ->condition('uid', $uid)
      ->count()
      ->execute();
  }

  /**
   * {@inheritdoc}
   */
  public function countActiveForUser(int $uid): int {
    $query = $this->getStorage()->getQuery()
      ->accessCheck(FALSE)
      ->condition('uid', $uid);
    return (int) $this->addNotExpiredCondition($query)->count()->execute();
  }

  /**
   * {@inheritdoc}
   */
  public function recordUse(ApplicationPasswordInterface $application_password, ?string $ip): void {
    $config = $this->configFactory->get('application_passwords.settings');
    $now = $this->time->getCurrentTime();
    $last = $application_password->getLastUsedTime();
    if ($last !== NULL && $now - $last < (int) $config->get('last_used_interval')) {
      return;
    }
    $this->database->update('application_password')
      ->fields([
        'last_used' => $now,
        'last_used_ip' => (int) $config->get('ip_retention') > 0 ? $ip : NULL,
      ])
      ->condition('id', $application_password->id())
      ->execute();
    $this->getStorage()->resetCache([(int) $application_password->id()]);
    $this->cacheTagsInvalidator->invalidateTags($application_password->getCacheTagsToInvalidate());
  }

  /**
   * {@inheritdoc}
   */
  public function revoke(ApplicationPasswordInterface $application_password, string $reason): void {
    $application_password->setRevocationReason($reason)->delete();
  }

  /**
   * {@inheritdoc}
   */
  public function revokeAllForUser(int $uid, string $reason): int {
    $ids = $this->getStorage()->getQuery()
      ->accessCheck(FALSE)
      ->condition('uid', $uid)
      ->execute();
    return $this->deleteInChunks($ids, $reason);
  }

  /**
   * {@inheritdoc}
   */
  public function revokeCreatedForOthers(int $creator_uid, string $reason): int {
    $ids = $this->getStorage()->getQuery()
      ->accessCheck(FALSE)
      ->condition('created_by', $creator_uid)
      ->condition('uid', $creator_uid, '<>')
      ->execute();
    return $this->deleteInChunks($ids, $reason);
  }

  /**
   * {@inheritdoc}
   */
  public function revokeOrphans(int $uid, string $uuid): int {
    $count = 0;
    foreach (['uid' => 'owner_uuid', 'created_by' => 'creator_uuid'] as $field => $uuid_field) {
      $query = $this->getStorage()->getQuery()->accessCheck(FALSE)->condition($field, $uid);
      $query->condition($query->orConditionGroup()
        ->notExists($uuid_field)
        ->condition($uuid_field, $uuid, '<>'));
      $reason = $field === 'uid' ? ApplicationPasswordEvents::REASON_ACCOUNT_DELETED : ApplicationPasswordEvents::REASON_CREATOR_REMOVED;
      $count += $this->deleteInChunks($query->execute(), $reason);
    }
    return $count;
  }

  /**
   * {@inheritdoc}
   */
  public function getGrantablePermissions(UserInterface $owner, ?AccountInterface $creator = NULL): array {
    $limit_by_creator = $creator !== NULL && $this->isForOther($owner, $creator);
    return array_filter(
      $this->permissionHandler->getPermissions(),
      static fn (string $permission): bool => $owner->hasPermission($permission) && (!$limit_by_creator || $creator->hasPermission($permission)),
      ARRAY_FILTER_USE_KEY,
    );
  }

  /**
   * {@inheritdoc}
   */
  public function getGrantableRoles(UserInterface $owner, ?AccountInterface $creator = NULL): array {
    $role_ids = $owner->getRoles(TRUE);
    if ($creator !== NULL && $this->isForOther($owner, $creator)) {
      $role_ids = array_intersect($role_ids, $creator->getRoles(TRUE));
    }
    $roles = [];
    foreach ($this->entityTypeManager->getStorage('user_role')->loadMultiple($role_ids) as $id => $role) {
      $roles[(string) $id] = (string) $role->label();
    }
    return $roles;
  }

  /**
   * Whether a password is being created by someone other than its owner.
   *
   * No creator (the command line, or code) counts as someone else for the
   * notification, but is trusted and not limited by a creator's access.
   */
  protected function isForOther(UserInterface $owner, ?AccountInterface $creator): bool {
    return $creator === NULL || (int) $creator->id() !== (int) $owner->id();
  }

  /**
   * Limits an entity query to passwords that have not expired.
   */
  protected function addNotExpiredCondition(QueryInterface $query): QueryInterface {
    return $query->condition($query->orConditionGroup()
      ->notExists('expires')
      ->condition('expires', $this->time->getCurrentTime(), '>'));
  }

  /**
   * Deletes passwords by ID in chunks, recording why.
   *
   * @param array<int|string, int|string> $ids
   *   Entity IDs.
   * @param string $reason
   *   The revocation reason.
   *
   * @return int
   *   How many were deleted.
   */
  protected function deleteInChunks(array $ids, string $reason): int {
    $count = 0;
    foreach (array_chunk($ids, static::CHUNK_SIZE) as $chunk) {
      $entities = $this->getStorage()->loadMultiple($chunk);
      foreach ($entities as $entity) {
        assert($entity instanceof ApplicationPasswordInterface);
        $entity->setRevocationReason($reason);
      }
      $this->getStorage()->delete($entities);
      $count += count($entities);
      $this->getStorage()->resetCache($chunk);
    }
    return $count;
  }

  /**
   * Returns the application password storage.
   */
  protected function getStorage(): EntityStorageInterface {
    return $this->entityTypeManager->getStorage('application_password');
  }

  /**
   * Loads a user entity, for an account that may be a session.
   */
  protected function loadUser(int $uid): ?UserInterface {
    $user = $this->entityTypeManager->getStorage('user')->load($uid);
    return $user instanceof UserInterface ? $user : NULL;
  }

}
