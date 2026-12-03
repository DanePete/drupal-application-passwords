<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Hook;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\Event\ApplicationPasswordRevokedEvent;
use Drupal\application_passwords\Password\RehashTrackingPassword;
use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Cache\CacheTagsInvalidatorInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Database\Connection;
use Drupal\Core\Datetime\DateFormatterInterface;
use Drupal\Core\Entity\EntityFormInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Field\FieldDefinitionInterface;
use Drupal\Core\Field\FieldItemListInterface;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Drupal\user\UserInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

/**
 * Account lifecycle, cron and field access hooks.
 */
final class ApplicationPasswordsHooks {

  use StringTranslationTrait;

  /**
   * Expired passwords deleted per cron run, to bound the run time.
   */
  protected const PURGE_BATCH = 100;

  /**
   * Constructs the hooks.
   */
  public function __construct(
    protected ApplicationPasswordManagerInterface $manager,
    protected CurrentApplicationPasswordInterface $currentApplicationPassword,
    protected ConfigFactoryInterface $configFactory,
    protected EntityTypeManagerInterface $entityTypeManager,
    protected Connection $database,
    protected TimeInterface $time,
    protected EventDispatcherInterface $eventDispatcher,
    protected DateFormatterInterface $dateFormatter,
    protected CacheTagsInvalidatorInterface $cacheTagsInvalidator,
    #[Autowire(service: 'application_passwords.password')]
    protected RehashTrackingPassword $rehashTracker,
    #[Autowire(service: 'logger.channel.application_passwords')]
    protected LoggerInterface $logger,
  ) {}

  /**
   * Implements hook_ENTITY_TYPE_update() for user.
   *
   * Blocking an account revokes its passwords, and the passwords it created
   * for other accounts, so a departing or compromised administrator leaves
   * no credentials behind. Changing its password revokes its own passwords
   * when configured; a login that only rehashes the stored password with a
   * newer algorithm or cost is not a change.
   */
  #[Hook('user_update')]
  public function userUpdate(UserInterface $account): void {
    $original = $account->getOriginal();
    if (!$original instanceof UserInterface) {
      return;
    }
    if ($original->isActive() && $account->isBlocked()) {
      $this->manager->revokeAllForUser((int) $account->id(), ApplicationPasswordEvents::REASON_ACCOUNT_BLOCKED);
      $this->manager->revokeCreatedForOthers((int) $account->id(), ApplicationPasswordEvents::REASON_CREATOR_REMOVED);
      return;
    }
    $old_hash = (string) $original->getPassword();
    $new_hash = (string) $account->getPassword();
    if ($old_hash !== $new_hash
      && $this->configFactory->get('application_passwords.settings')->get('revoke_on_password_change')
      && !$this->rehashTracker->isRehash($old_hash, $new_hash)) {
      $this->manager->revokeAllForUser((int) $account->id(), ApplicationPasswordEvents::REASON_PASSWORD_CHANGED);
    }
  }

  /**
   * Implements hook_ENTITY_TYPE_insert() for user.
   *
   * A new account cannot own passwords yet, so any that carry its user ID
   * were left by an earlier account whose rows were removed behind the
   * entity API. They are revoked rather than listed on the new account.
   */
  #[Hook('user_insert')]
  public function userInsert(UserInterface $account): void {
    $this->manager->revokeOrphans((int) $account->id(), (string) $account->uuid());
  }

  /**
   * Implements hook_ENTITY_TYPE_predelete() for user.
   */
  #[Hook('user_predelete')]
  public function userPredelete(UserInterface $account): void {
    $this->manager->revokeAllForUser((int) $account->id(), ApplicationPasswordEvents::REASON_ACCOUNT_DELETED);
    $this->manager->revokeCreatedForOthers((int) $account->id(), ApplicationPasswordEvents::REASON_CREATOR_REMOVED);
  }

  /**
   * Implements hook_ENTITY_TYPE_access() for user.
   *
   * A request made with an application password can never delete or cancel
   * an account: deleting through JSON:API or REST runs the site's
   * cancellation method, which could lock the owner out or delete content,
   * and would skip the email confirmation the account form asks for. This
   * matches the cancel routes, which refuse application passwords.
   */
  #[Hook('user_access')]
  public function userAccess(UserInterface $user, string $operation, AccountInterface $account): AccessResultInterface {
    if ($operation === 'delete' && $this->currentApplicationPassword->get() !== NULL) {
      return AccessResult::forbidden('An application password cannot delete or cancel accounts.')->setCacheMaxAge(0);
    }
    return AccessResult::neutral();
  }

  /**
   * Implements hook_mail().
   *
   * Tells an account that someone else created an application password for
   * it, so a password made behind the owner's back does not go unnoticed.
   *
   * @param string $key
   *   The mail key.
   * @param array<string, mixed> $message
   *   The message.
   * @param array<string, mixed> $params
   *   The parameters: application_password, owner and creator.
   */
  #[Hook('mail')]
  public function mail(string $key, array &$message, array $params): void {
    if ($key !== 'created_for_you') {
      return;
    }
    $password = $params['application_password'];
    $owner = $params['owner'];
    assert($password instanceof ApplicationPasswordInterface && $owner instanceof UserInterface);
    $creator = $params['creator'] ?? NULL;
    $options = ['langcode' => $message['langcode']];
    $site = (string) $this->configFactory->get('system.site')->get('name');
    $expires = $password->getExpiry();

    $message['subject'] = $this->t('An application password was created for your account on @site', ['@site' => $site], $options);
    $args = [
      '@creator' => $creator instanceof AccountInterface ? $creator->getDisplayName() : '',
      '@label' => (string) $password->label(),
      '@site' => $site,
    ];
    $message['body'][] = $creator instanceof AccountInterface
      ? $this->t('@creator created the application password "@label" for your account on @site.', $args, $options)
      : $this->t('The application password "@label" was created for your account on @site from the command line.', $args, $options);
    $message['body'][] = $this->t("It lets an app or script use the site's APIs as you, within the limits it was given. Its identifier is @identifier. @expiry", [
      '@identifier' => $password->getDisplayIdentifier(),
      '@expiry' => $expires === NULL
        ? $this->t('It does not expire.', [], $options)
        : $this->t('It expires on @date.', ['@date' => $this->dateFormatter->format($expires, 'long', '', NULL, $message['langcode'])], $options),
    ], $options);
    $message['body'][] = $this->t('If you did not expect this, contact the site administrators. You can see and revoke your application passwords at @url', [
      '@url' => Url::fromRoute('application_passwords.user', ['user' => $owner->id()], ['absolute' => TRUE])->toString(),
    ], $options);
  }

  /**
   * Implements hook_ENTITY_TYPE_delete() for application_password.
   *
   * Every deletion is a revocation, whichever code path deleted it.
   */
  #[Hook('application_password_delete')]
  public function applicationPasswordDelete(ApplicationPasswordInterface $application_password): void {
    $reason = $application_password->getRevocationReason();
    $this->eventDispatcher->dispatch(new ApplicationPasswordRevokedEvent($application_password, $reason), ApplicationPasswordEvents::REVOKED);
    $this->logger->info('Application password @id revoked: @reason.', [
      '@id' => $application_password->id(),
      '@reason' => $reason,
    ]);
  }

  /**
   * Implements hook_entity_field_access().
   *
   * A request made with an application password can never change any
   * account's password or email address, whatever its permissions: either
   * would turn a revocable credential into the whole account, through a
   * password reset. Covers every API that checks field access (JSON:API,
   * REST, and GraphQL mutations built on the entity API).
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
  #[Hook('entity_field_access')]
  public function entityFieldAccess(string $operation, FieldDefinitionInterface $field_definition, AccountInterface $account, ?FieldItemListInterface $items = NULL): AccessResultInterface {
    if ($operation !== 'edit'
      || $field_definition->getTargetEntityTypeId() !== 'user'
      || !in_array($field_definition->getName(), ['pass', 'mail'], TRUE)) {
      return AccessResult::neutral();
    }
    if ($this->currentApplicationPassword->get() !== NULL) {
      return AccessResult::forbidden('An application password cannot change account passwords or email addresses.')->setCacheMaxAge(0);
    }
    return AccessResult::neutral();
  }

  /**
   * Implements hook_form_FORM_ID_alter() for user_form.
   *
   * Warns before a password change revokes the account's passwords.
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  #[Hook('form_user_form_alter')]
  public function formUserFormAlter(array &$form, FormStateInterface $form_state): void {
    if (!isset($form['account']['pass']) || !$this->configFactory->get('application_passwords.settings')->get('revoke_on_password_change')) {
      return;
    }
    $form_object = $form_state->getFormObject();
    $account = $form_object instanceof EntityFormInterface ? $form_object->getEntity() : NULL;
    if (!$account instanceof UserInterface || $account->isNew()) {
      return;
    }
    $count = $this->manager->countForUser((int) $account->id());
    $existing = $form['account']['pass']['#description'] ?? NULL;
    if ($count === 0 || is_array($existing)) {
      return;
    }
    $notice = $this->formatPlural($count,
      'Changing the password also revokes this account’s application password.',
      'Changing the password also revokes this account’s @count application passwords.');
    $form['account']['pass']['#description'] = $existing === NULL
      ? $notice
      : $this->t('@description @notice', ['@description' => $existing, '@notice' => $notice]);
  }

  /**
   * Implements hook_cron().
   *
   * Erases last-used IP addresses past their retention, and deletes passwords
   * that have been expired for longer than the expired retention. Addresses
   * are erased with one UPDATE per 500 passwords, and at most PURGE_BATCH
   * passwords are deleted per run.
   */
  #[Hook('cron')]
  public function cron(): void {
    $config = $this->configFactory->get('application_passwords.settings');
    $now = $this->time->getCurrentTime();

    // The addresses are erased behind the entity API, so whatever cached a
    // rendering of these passwords (the owner's tab, the overview, a view) is
    // invalidated by their cache tags here: it would otherwise keep showing
    // an erased address long past the retention period.
    $ip_retention = (int) $config->get('ip_retention');
    $find_ips = $this->database->select('application_password', 'ap')
      ->fields('ap', ['id'])
      ->isNotNull('last_used_ip');
    if ($ip_retention > 0) {
      $find_ips->condition('last_used', $now - $ip_retention, '<');
    }
    $ids = array_map('intval', $find_ips->execute()?->fetchCol() ?? []);
    $storage = $this->entityTypeManager->getStorage('application_password');
    foreach (array_chunk($ids, 500) as $chunk) {
      $erase_ips = $this->database->update('application_password')
        ->fields(['last_used_ip' => NULL])
        ->condition('id', $chunk, 'IN');
      if ($ip_retention > 0) {
        // A use recorded since the select keeps its new address.
        $erase_ips->condition('last_used', $now - $ip_retention, '<');
      }
      $erase_ips->execute();
      $storage->resetCache($chunk);
      $this->cacheTagsInvalidator->invalidateTags(array_map(static fn (int $id): string => 'application_password:' . $id, $chunk));
    }

    $ids = $storage->getQuery()
      ->accessCheck(FALSE)
      ->condition('expires', $now - (int) $config->get('expired_retention'), '<')
      ->sort('expires')
      ->range(0, static::PURGE_BATCH)
      ->execute();
    if ($ids) {
      $expired = $storage->loadMultiple($ids);
      foreach ($expired as $password) {
        assert($password instanceof ApplicationPasswordInterface);
        $password->setRevocationReason(ApplicationPasswordEvents::REASON_EXPIRED);
      }
      $storage->delete($expired);
    }
  }

}
