<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Drush\Commands;

use Consolidation\OutputFormatters\StructuredData\RowsOfFields;
use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\ApplicationPasswordListBuilder;
use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\ExpiryDate;
use Drupal\application_passwords\IpRange;
use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\user\UserInterface;
use Drush\Attributes as CLI;
use Drush\Commands\AutowireTrait;
use Drush\Commands\DrushCommands;

/**
 * Drush commands to create, list and revoke application passwords.
 *
 * The command methods must not be named create(): that would replace the
 * static create() factory AutowireTrait provides, and Drush would then fail
 * to build the class and silently drop every command in it.
 *
 * Built for deploy scripts: create prints only the password on stdout and its
 * message on stderr, so TOKEN=$(drush ap-create ...) captures just the
 * password. Messages use DrushStyle, as Drush 13.7 deprecated logger
 * success messages.
 */
final class ApplicationPasswordsCommands extends DrushCommands {

  use AutowireTrait;

  /**
   * Field labels for the list command.
   */
  protected const LIST_LABELS = [
    'id' => 'ID',
    'identifier' => 'Identifier',
    'label' => 'Name',
    'user' => 'User',
    'created' => 'Created',
    'expires' => 'Expires',
    'last_used' => 'Last used',
    'route_groups' => 'APIs',
    'roles' => 'Roles',
    'permissions' => 'Permissions',
    'created_by' => 'Created by',
    'allowed_ips' => 'IP limits',
    'status' => 'Status',
  ];

  /**
   * Constructs the commands.
   */
  public function __construct(
    protected ApplicationPasswordManagerInterface $manager,
    protected EntityTypeManagerInterface $entityTypeManager,
    protected ConfigFactoryInterface $configFactory,
    protected TimeInterface $time,
  ) {
    parent::__construct();
  }

  /**
   * Creates an application password and prints it once.
   *
   * @param string $user
   *   The account: user name, email address or user ID.
   * @param string $label
   *   A name for the password, unique for the account.
   * @param array<string, mixed> $options
   *   The command options.
   */
  #[CLI\Command(name: 'application-passwords:create', aliases: ['ap-create'])]
  #[CLI\Argument(name: 'user', description: 'The account: user name, email address or user ID.')]
  #[CLI\Argument(name: 'label', description: 'A name for the password, unique for the account.')]
  #[CLI\Option(name: 'expires', description: 'When it expires: a duration (90d, 12h, 2w), a date (2027-01-31, end of that day) or "never". Defaults to the site\'s suggested lifetime.')]
  #[CLI\Option(name: 'route-groups', description: 'Comma-separated route group IDs to limit it to, such as jsonapi,mcp.')]
  #[CLI\Option(name: 'permissions', description: 'Comma-separated permissions to limit it to.')]
  #[CLI\Option(name: 'roles', description: 'Comma-separated roles of the account it may act with.')]
  #[CLI\Option(name: 'allowed-ips', description: 'Comma-separated IP addresses or CIDR ranges it may be used from.')]
  #[CLI\Option(name: 'skip-notify', description: 'Do not email the account about the new password, whatever the site setting says.')]
  #[CLI\Option(name: 'json', description: 'Print JSON with the password, its ID, identifier and expiry instead of the bare password.')]
  #[CLI\Usage(name: 'drush application-passwords:create ci-bot "Deploy pipeline" --expires=30d --route-groups=jsonapi', description: 'Create a 30-day password for the ci-bot account that only works on JSON:API.')]
  #[CLI\Usage(name: 'TOKEN=$(drush ap-create ci-bot "Nightly sync" --permissions="access content")', description: 'Capture a password limited to one permission in a shell variable.')]
  public function createPassword(
    string $user,
    string $label,
    array $options = [
      'expires' => self::REQ,
      'route-groups' => self::REQ,
      'permissions' => self::REQ,
      'roles' => self::REQ,
      'allowed-ips' => self::REQ,
      'skip-notify' => FALSE,
      'json' => FALSE,
    ],
  ): int {
    $account = $this->loadUser($user);
    $create_options = [
      'expires' => $this->parseExpires($options['expires'] ?? NULL),
      'route_groups' => $this->csv($options['route-groups'] ?? NULL),
      'permissions' => $this->csv($options['permissions'] ?? NULL),
      'roles' => $this->csv($options['roles'] ?? NULL),
      'allowed_ips' => IpRange::split((string) ($options['allowed-ips'] ?? '')),
    ];
    if (!empty($options['skip-notify'])) {
      $create_options['notify'] = FALSE;
    }
    // No creator: the command line is trusted, and recorded as such.
    $new = $this->manager->create($account, $label, $create_options);
    $entity = $new->applicationPassword;

    if (!empty($options['json'])) {
      $this->output()->writeln((string) json_encode([
        'id' => (int) $entity->id(),
        'uuid' => $entity->uuid(),
        'identifier' => $entity->getDisplayIdentifier(),
        'user' => $account->getAccountName(),
        'password' => $new->getPassword(),
        'expires' => $entity->getExpiry() === NULL ? NULL : gmdate(DATE_ATOM, $entity->getExpiry()),
      ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }
    else {
      $this->output()->writeln($new->getPassword());
    }
    // On stderr, so that $(drush ap-create ...) captures only the password.
    $this->io()->getErrorStyle()->success(dt('Created application password @id (@identifier). Store it now: it cannot be shown again.', [
      '@id' => $entity->id(),
      '@identifier' => $entity->getDisplayIdentifier(),
    ]));
    return self::EXIT_SUCCESS;
  }

  /**
   * Lists application passwords, never their secrets.
   *
   * @param array<string, mixed> $options
   *   The command options.
   */
  #[CLI\Command(name: 'application-passwords:list', aliases: ['ap-list'])]
  #[CLI\Option(name: 'user', description: 'Only list this account\'s passwords: user name, email address or user ID.')]
  #[CLI\FieldLabels(labels: self::LIST_LABELS)]
  #[CLI\DefaultTableFields(fields: ['id', 'identifier', 'label', 'user', 'expires', 'last_used', 'status'])]
  #[CLI\FilterDefaultField(field: 'label')]
  #[CLI\Usage(name: 'drush application-passwords:list --user=ci-bot', description: 'List the ci-bot account\'s passwords.')]
  #[CLI\Usage(name: 'drush ap-list --format=json', description: 'List every password as JSON.')]
  public function listPasswords(array $options = ['user' => self::REQ, 'format' => 'table']): RowsOfFields {
    $storage = $this->entityTypeManager->getStorage('application_password');
    $query = $storage->getQuery()->accessCheck(FALSE)->sort('id');
    if (!empty($options['user'])) {
      $query->condition('uid', $this->loadUser((string) $options['user'])->id());
    }
    $now = $this->time->getCurrentTime();
    $date = static fn (?int $timestamp): string => $timestamp === NULL ? '' : gmdate('Y-m-d H:i', $timestamp) . ' UTC';

    $rows = [];
    foreach (array_chunk($query->execute(), 100) as $chunk) {
      foreach ($storage->loadMultiple($chunk) as $password) {
        assert($password instanceof ApplicationPasswordInterface);
        $rows[(int) $password->id()] = [
          'id' => (int) $password->id(),
          'identifier' => $password->getDisplayIdentifier(),
          'label' => (string) $password->label(),
          'user' => (string) $password->getOwnerAccount()?->getAccountName(),
          'created' => $date($password->getCreatedTime()),
          'expires' => $password->getExpiry() === NULL ? 'never' : $date($password->getExpiry()),
          'last_used' => $password->getLastUsedTime() === NULL ? 'never' : $date($password->getLastUsedTime()),
          'route_groups' => implode(',', $password->getRouteGroups()) ?: 'all',
          'roles' => implode(',', $password->getScopedRoles()) ?: ($password->hasPermissionScope() ? 'authenticated' : 'all'),
          'permissions' => implode(',', $password->getScopedPermissions()) ?: 'all',
          'created_by' => match (TRUE) {
            $password->getCreatorId() === NULL => 'command line',
            $password->getCreatorId() === (int) $password->getOwnerId() => 'owner',
            default => (string) ($password->getCreator()?->getAccountName() ?? 'deleted account'),
          },
          'allowed_ips' => implode(',', $password->getAllowedIps()) ?: 'any',
          'status' => $password->isExpired($now) ? 'expired' : 'active',
        ];
      }
      $storage->resetCache($chunk);
    }
    return new RowsOfFields($rows);
  }

  /**
   * Revokes application passwords.
   *
   * @param string $passwords
   *   Comma-separated IDs, identifiers or whole passwords.
   * @param array<string, mixed> $options
   *   The command options.
   */
  #[CLI\Command(name: 'application-passwords:revoke', aliases: ['ap-revoke'])]
  #[CLI\Argument(name: 'passwords', description: 'Comma-separated IDs or identifiers (dap_...) of the passwords to revoke. A whole password works too, but keeps it in your shell history.')]
  #[CLI\Option(name: 'user', description: 'Revoke every password of this account instead: user name, email address or user ID.')]
  #[CLI\Usage(name: 'drush application-passwords:revoke 12,15', description: 'Revoke passwords 12 and 15.')]
  #[CLI\Usage(name: 'drush ap-revoke dap_3fJ9kQ2mXc8L', description: 'Revoke the password with this identifier, for example one found in a leaked log.')]
  #[CLI\Usage(name: 'drush ap-revoke --user=ci-bot -y', description: 'Revoke every password of the ci-bot account.')]
  public function revokePasswords(string $passwords = '', array $options = ['user' => self::REQ]): int {
    if (!empty($options['user'])) {
      $account = $this->loadUser((string) $options['user']);
      $count = $this->manager->countForUser((int) $account->id());
      if ($count === 0) {
        $this->io()->note(dt('@name has no application passwords.', ['@name' => $account->getAccountName()]));
        return self::EXIT_SUCCESS;
      }
      $question = dt('Revoke all @count application passwords of @name?', [
        '@count' => $count,
        '@name' => $account->getAccountName(),
      ]);
      if (!$this->io()->confirm($question)) {
        return self::EXIT_FAILURE;
      }
      $revoked = $this->manager->revokeAllForUser((int) $account->id(), ApplicationPasswordEvents::REASON_COMMAND);
      $this->io()->success(dt('Revoked @count application passwords.', ['@count' => $revoked]));
      return self::EXIT_SUCCESS;
    }

    $items = $this->csv($passwords);
    if ($items === []) {
      throw new \InvalidArgumentException(dt('Name the passwords to revoke, or use --user to revoke all of an account\'s.'));
    }
    $storage = $this->entityTypeManager->getStorage('application_password');
    $missing = [];
    foreach ($items as $item) {
      $password = ctype_digit($item) ? $storage->load($item) : NULL;
      if ($password === NULL && ($selector = ApplicationPasswordListBuilder::selectorFromSearch($item)) !== NULL) {
        $password = $this->manager->findBySelector($selector);
      }
      if (!$password instanceof ApplicationPasswordInterface) {
        // Never echo what was given: it may be a whole password.
        $missing[] = ctype_digit($item) ? $item : substr($item, 0, 16) . '…';
        continue;
      }
      $this->manager->revoke($password, ApplicationPasswordEvents::REASON_COMMAND);
      $this->io()->success(dt('Revoked application password @id (@identifier).', [
        '@id' => $password->id(),
        '@identifier' => $password->getDisplayIdentifier(),
      ]));
    }
    if ($missing) {
      $this->io()->error(dt('No application password found for: @items', ['@items' => implode(', ', $missing)]));
      return self::EXIT_FAILURE;
    }
    return self::EXIT_SUCCESS;
  }

  /**
   * Loads an account by user ID, email address or user name.
   *
   * User names may hold "@" or be all digits, so one text can name several
   * accounts: one by its name, another by its email address or user ID.
   * Picking one of them would create or revoke credentials of an account
   * nobody meant, so every reading is tried and an ambiguous text is
   * refused.
   */
  protected function loadUser(string $identifier): UserInterface {
    $storage = $this->entityTypeManager->getStorage('user');
    $matches = $storage->loadByProperties(['name' => $identifier]);
    if (str_contains($identifier, '@')) {
      $matches += $storage->loadByProperties(['mail' => $identifier]);
    }
    if (ctype_digit($identifier) && ($account = $storage->load($identifier))) {
      $matches[(int) $account->id()] = $account;
    }
    // The anonymous account (user ID 0) can hold no passwords.
    unset($matches[0]);
    if (count($matches) > 1) {
      throw new \InvalidArgumentException(dt('"@identifier" matches more than one account (user IDs @ids). Give the user ID, name or email address of the one you mean.', [
        '@identifier' => $identifier,
        '@ids' => implode(', ', array_keys($matches)),
      ]));
    }
    $account = reset($matches);
    if (!$account instanceof UserInterface) {
      throw new \InvalidArgumentException(dt('No account matches "@identifier".', ['@identifier' => $identifier]));
    }
    return $account;
  }

  /**
   * Turns the --expires option into a timestamp, or NULL for never.
   */
  protected function parseExpires(mixed $value): ?int {
    $now = $this->time->getCurrentTime();
    if ($value === NULL || $value === '' || $value === TRUE) {
      $default = (int) $this->configFactory->get('application_passwords.settings')->get('default_lifetime');
      return $default > 0 ? $now + $default : NULL;
    }
    $value = strtolower(trim((string) $value));
    if ($value === 'never') {
      return NULL;
    }
    if (preg_match('/^(\d+)\s*([hdw])$/', $value, $matches)) {
      return $now + (int) $matches[1] * ['h' => 3600, 'd' => 86400, 'w' => 604800][$matches[2]];
    }
    if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $value)) {
      // Strict: 2027-02-30 is refused, not rolled over to 2 March.
      $end_of_day = ExpiryDate::endOfDay($value, date_default_timezone_get());
      if ($end_of_day !== NULL) {
        return $end_of_day;
      }
      throw new \InvalidArgumentException(dt('"@date" is not a valid date.', ['@date' => $value]));
    }
    throw new \InvalidArgumentException(dt('Cannot read the expiry "@expires". Use a duration such as 90d, a date such as 2027-01-31, or "never".', ['@expires' => $value]));
  }

  /**
   * Splits a comma-separated option into trimmed, non-empty values.
   *
   * @return string[]
   *   The values.
   */
  protected function csv(mixed $value): array {
    if (!is_string($value) || $value === '') {
      return [];
    }
    return array_values(array_filter(array_map('trim', explode(',', $value)), static fn (string $item): bool => $item !== ''));
  }

}
