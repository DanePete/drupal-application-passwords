<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Datetime\DateFormatterInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Drupal\user\PermissionHandlerInterface;

/**
 * Renders application passwords as tables for the user and admin pages.
 *
 * Status is always spelled out in words ("Expired", "Never used"), never
 * shown by color alone, and the table's cache lifetime ends when the next
 * listed password expires, so a cached page never shows an expired password
 * as active.
 */
class ApplicationPasswordDisplay {

  use StringTranslationTrait;

  /**
   * Permission titles, keyed by machine name, loaded once.
   *
   * @var array<string, string>|null
   */
  protected ?array $permissionTitles = NULL;

  /**
   * Constructs the display helper.
   */
  public function __construct(
    protected DateFormatterInterface $dateFormatter,
    protected TimeInterface $time,
    protected RoutePolicy $routePolicy,
    protected PermissionHandlerInterface $permissionHandler,
    protected EntityTypeManagerInterface $entityTypeManager,
    protected AccountInterface $currentUser,
  ) {}

  /**
   * Builds a table of application passwords.
   *
   * @param \Drupal\application_passwords\ApplicationPasswordInterface[] $passwords
   *   The passwords to list.
   * @param bool $show_owner
   *   Whether to add a column naming the owner.
   * @param \Drupal\Core\StringTranslation\TranslatableMarkup|string $empty
   *   The text shown when there are none.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function buildTable(array $passwords, bool $show_owner, $empty): array {
    $now = $this->time->getCurrentTime();
    $cacheability = (new CacheableMetadata())
      ->addCacheTags($this->entityTypeManager->getDefinition('application_password')->getListCacheTags())
      ->addCacheContexts(['user.permissions']);

    $header = [
      'label' => $this->t('Name'),
      'identifier' => $this->t('Identifier'),
    ];
    if ($show_owner) {
      $header['owner'] = $this->t('User');
    }
    $header += [
      'created' => $this->t('Created'),
      'created_by' => $this->t('Created by'),
      'expires' => $this->t('Expires'),
      'last_used' => $this->t('Last used'),
      'access' => $this->t('Access'),
      'operations' => $this->t('Operations'),
    ];

    $rows = [];
    foreach ($passwords as $password) {
      $cacheability->addCacheableDependency($password);
      $expiry = $password->getExpiry();
      if ($expiry !== NULL && $expiry > $now) {
        $cacheability->mergeCacheMaxAge($expiry - $now);
      }

      $row = [
        'label' => ['data' => ['#plain_text' => (string) $password->label()]],
        'identifier' => ['data' => ['#markup' => '<code>' . $password->getDisplayIdentifier() . '</code>']],
      ];
      if ($show_owner) {
        $owner = $password->getOwnerAccount();
        if ($owner) {
          $cacheability->addCacheableDependency($owner);
        }
        $row['owner'] = $owner ? ['data' => $owner->toLink()->toRenderable()] : $this->t('Missing account');
      }
      $row += [
        'created' => $this->formatDate($password->getCreatedTime()),
        'created_by' => ['data' => $this->buildCreator($password, $cacheability)],
        'expires' => ['data' => $this->buildExpiry($password, $now)],
        'last_used' => ['data' => $this->buildLastUsed($password)],
        'access' => ['data' => $this->buildAccessSummary($password)],
        'operations' => ['data' => $this->buildOperations($password, $cacheability)],
      ];
      $rows[] = ['data' => $row, 'data-application-password-id' => $password->id()];
    }

    // On small screens the table scrolls sideways in its own box, keeping
    // rows intact, rather than pushing the whole page sideways.
    $build = [
      '#type' => 'container',
      '#attributes' => ['class' => ['application-passwords-scroll']],
      '#attached' => ['library' => ['application_passwords/admin']],
      'table' => [
        '#type' => 'table',
        '#header' => $header,
        '#rows' => $rows,
        '#empty' => $empty,
        '#attributes' => ['class' => ['application-passwords-table']],
      ],
    ];
    $cacheability->applyTo($build);
    return $build;
  }

  /**
   * Describes when a password expires, in words.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function buildExpiry(ApplicationPasswordInterface $password, int $now): array {
    $expiry = $password->getExpiry();
    if ($expiry === NULL) {
      return ['#markup' => $this->t('Never')];
    }
    if ($expiry <= $now) {
      return [
        '#markup' => '<strong>' . $this->t('Expired') . '</strong> ' . $this->formatDate($expiry),
      ];
    }
    return ['#markup' => $this->formatDate($expiry)];
  }

  /**
   * Describes when and where a password was last used.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function buildLastUsed(ApplicationPasswordInterface $password): array {
    $last_used = $password->getLastUsedTime();
    if ($last_used === NULL) {
      return ['#markup' => $this->t('Never used')];
    }
    $build = ['#markup' => $this->formatDate($last_used)];
    if ($ip = $password->getLastUsedIp()) {
      $build['#markup'] .= '<br><span class="application-passwords-table__ip">' . $this->t('from @ip', ['@ip' => $ip]) . '</span>';
    }
    return $build;
  }

  /**
   * Summarizes what a password may reach: APIs, permissions, addresses.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function buildAccessSummary(ApplicationPasswordInterface $password): array {
    $groups = $this->routePolicy->getRouteGroups();
    $route_groups = $password->getRouteGroups();
    $items = [];
    $items[] = $route_groups === []
      ? $this->t('All APIs')
      : $this->t('APIs: @groups', ['@groups' => implode(', ', array_map(static fn (string $id): string => (string) ($groups[$id]['label'] ?? $id), $route_groups))]);

    $roles = $password->getScopedRoles();
    if ($roles !== []) {
      $role_labels = [];
      foreach ($this->entityTypeManager->getStorage('user_role')->loadMultiple($roles) as $id => $role) {
        $role_labels[$id] = (string) $role->label();
      }
      $items[] = $this->t('Roles: @roles', ['@roles' => implode(', ', array_map(static fn (string $id): string => $role_labels[$id] ?? $id, $roles))]);
    }

    $permissions = $password->getScopedPermissions();
    if ($permissions === []) {
      // Limited to roles, a password has what those roles grant, which is
      // not everything its owner may do.
      $items[] = $roles === []
        ? $this->t("All of the owner's permissions")
        : $this->t('All permissions of those roles');
    }
    else {
      $titles = array_map(fn (string $name): string => $this->getPermissionTitle($name), $permissions);
      $items[] = $this->formatPlural(count($titles), '1 permission: @list', '@count permissions: @list', ['@list' => implode(', ', $titles)]);
    }

    if ($ips = $password->getAllowedIps()) {
      $items[] = $this->t('Only from @ips', ['@ips' => implode(', ', $ips)]);
    }

    return [
      '#theme' => 'item_list',
      '#items' => $items,
      '#attributes' => ['class' => ['application-passwords-table__access']],
    ];
  }

  /**
   * Names who created a password: the owner, another account, or the CLI.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  public function buildCreator(ApplicationPasswordInterface $password, CacheableMetadata $cacheability): array {
    $creator_id = $password->getCreatorId();
    if ($creator_id === NULL) {
      return ['#markup' => $this->t('Command line')];
    }
    if ($creator_id === (int) $password->getOwnerId()) {
      return ['#markup' => $this->t('Owner')];
    }
    $creator = $password->getCreator();
    if ($creator === NULL) {
      return ['#markup' => $this->t('Deleted account')];
    }
    $cacheability->addCacheableDependency($creator);
    return $creator->toLink()->toRenderable();
  }

  /**
   * Returns a permission's human title, or its machine name.
   */
  public function getPermissionTitle(string $permission): string {
    if ($this->permissionTitles === NULL) {
      $this->permissionTitles = [];
      foreach ($this->permissionHandler->getPermissions() as $name => $definition) {
        $this->permissionTitles[$name] = strip_tags((string) $definition['title']);
      }
    }
    return $this->permissionTitles[$permission] ?? $permission;
  }

  /**
   * Formats a timestamp in the site's medium date format.
   */
  public function formatDate(int $timestamp): string {
    return $this->dateFormatter->format($timestamp, 'medium');
  }

  /**
   * Builds the operations for a row: revoke, if allowed.
   *
   * @return array<string, mixed>
   *   A render array.
   */
  protected function buildOperations(ApplicationPasswordInterface $password, CacheableMetadata $cacheability): array {
    $url = $password->toUrl('delete-form');
    $access = $url->access($this->currentUser, TRUE);
    $cacheability->addCacheableDependency($access);
    if (!$access->isAllowed()) {
      return [];
    }
    return [
      '#type' => 'operations',
      '#links' => [
        'revoke' => [
          'title' => $this->t('Revoke <span class="visually-hidden">@label</span>', ['@label' => (string) $password->label()]),
          'url' => $url,
        ],
      ],
    ];
  }

  /**
   * Returns the URL of a user's application password page.
   */
  public static function userPageUrl(int $uid): Url {
    return Url::fromRoute('application_passwords.user', ['user' => $uid]);
  }

}
