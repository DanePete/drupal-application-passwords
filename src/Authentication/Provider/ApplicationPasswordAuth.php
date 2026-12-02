<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Authentication\Provider;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\Authentication\Credentials;
use Drupal\application_passwords\AuthenticatedApplicationPassword;
use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\application_passwords\Event\ApplicationPasswordAuthenticatedEvent;
use Drupal\application_passwords\Event\ApplicationPasswordAuthenticationFailedEvent;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\IpRange;
use Drupal\application_passwords\RoutePolicy;
use Drupal\application_passwords\Token\Token;
use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Authentication\AuthenticationProviderFilterInterface;
use Drupal\Core\Authentication\AuthenticationProviderInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Flood\FloodInterface;
use Drupal\Core\Routing\RouteObjectInterface;
use Drupal\Core\Session\AccessPolicyProcessorInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Session\UserSession;
use Drupal\user\UserInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Symfony\Component\HttpKernel\Exception\UnauthorizedHttpException;
use Symfony\Component\Routing\Route;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;

/**
 * Authenticates requests that carry an application password.
 *
 * Accepts HTTP Basic "username:password" (as WordPress clients send it) and,
 * if enabled, "Authorization: Bearer <password>" (as MCP clients send it).
 * It claims a request only when the password has this module's format, so
 * core's basic_auth keeps handling ordinary account passwords on the same
 * header: this provider is registered at priority 110, ahead of basic_auth's
 * 100, and simply passes on anything that is not an application password.
 *
 * Nothing about a successful authentication is cached between requests: the
 * selector is looked up, the hash compared, and the expiry, owner and IP
 * limits checked on every request, so a revoked or expired password fails on
 * the very next request.
 *
 * The request runs as a UserSession, as with a browser session, whose roles
 * are narrowed by the password's scope (see
 * AuthenticatedApplicationPassword::getEffectiveRoles()); the access policy
 * narrows its permissions.
 *
 * Refusals are not thrown here, before routing, where the response format is
 * not yet known. The request continues as anonymous and the exception is
 * thrown after routing by AuthenticationFailureSubscriber, so a JSON:API
 * client gets a JSON:API error document rather than an HTML page.
 */
final class ApplicationPasswordAuth implements AuthenticationProviderInterface, AuthenticationProviderFilterInterface {

  /**
   * The authentication provider ID used in route _auth options.
   */
  public const PROVIDER_ID = 'application_passwords';

  /**
   * Flood event for a password that is not genuine, per client IP.
   *
   * A wrong secret for a real selector and a selector that does not exist
   * count alike, against one limit, and get the same response: separate
   * budgets would let a client tell from a 429 against a 401 whether an
   * identifier it has seen still exists.
   */
  public const FLOOD_EVENT = 'application_passwords.failed_ip';

  /**
   * Flood event that throttles log messages, per password and reason.
   */
  public const LOG_THROTTLE_EVENT = 'application_passwords.logged';

  /**
   * How often a refusal is logged for one password and reason, in seconds.
   */
  public const LOG_THROTTLE_INTERVAL = 86400;

  /**
   * The permission a creator needs, now, for passwords made for others.
   */
  public const CREATE_FOR_OTHERS_PERMISSION = 'create application passwords for other accounts';

  /**
   * The request attribute holding a refusal to throw after routing.
   */
  public const FAILURE_ATTRIBUTE = '_application_passwords_failure';

  /**
   * The request attribute holding the account the request runs as.
   *
   * Kept so the account, with its narrowed roles, can be put back after a
   * container rebuild.
   *
   * @see \Drupal\application_passwords\EventSubscriber\ContainerRebuildSubscriber
   */
  public const ACCOUNT_ATTRIBUTE = '_application_passwords_account';

  /**
   * Credentials already parsed, per request; FALSE when there are none.
   *
   * The authentication manager asks applies() several times per request.
   *
   * @var \WeakMap<\Symfony\Component\HttpFoundation\Request, \Drupal\application_passwords\Authentication\Credentials|false>
   */
  protected \WeakMap $parsed;

  /**
   * Constructs the provider.
   */
  public function __construct(
    protected ApplicationPasswordManagerInterface $manager,
    protected ConfigFactoryInterface $configFactory,
    protected FloodInterface $flood,
    protected EventDispatcherInterface $eventDispatcher,
    protected RoutePolicy $routePolicy,
    protected TimeInterface $time,
    #[Autowire(service: 'logger.channel.application_passwords')]
    protected LoggerInterface $logger,
    protected AccessPolicyProcessorInterface $accessPolicyProcessor,
  ) {
    $this->parsed = new \WeakMap();
  }

  /**
   * {@inheritdoc}
   */
  public function applies(Request $request): bool {
    return $this->getCredentials($request) !== NULL;
  }

  /**
   * Returns the application password credentials on a request, if any.
   *
   * Costs nothing on requests without an Authorization header, which is
   * every ordinary page view.
   */
  public function getCredentials(Request $request): ?Credentials {
    if (!isset($this->parsed[$request])) {
      $this->parsed[$request] = $this->extractCredentials($request) ?? FALSE;
    }
    return $this->parsed[$request] ?: NULL;
  }

  /**
   * {@inheritdoc}
   */
  public function authenticate(Request $request): ?AccountInterface {
    $credentials = $this->getCredentials($request);
    if ($credentials === NULL) {
      return NULL;
    }
    $config = $this->configFactory->get('application_passwords.settings');

    // Check the password first: a genuine password is never turned away by
    // other clients' failures from the same address. The check reads one row
    // and loads nothing, so a wrong secret for a real password costs the
    // same as a made-up password.
    ['id' => $id, 'genuine' => $genuine] = $this->manager->checkToken($credentials->token);

    // Anything that is not a genuine password counts against one per-IP
    // budget, whether its selector exists or not and over HTTP or HTTPS. A
    // genuine password never reaches this gate, so it is never locked out by
    // other clients' failures from the same address.
    if (!$genuine) {
      $window = (int) $config->get('flood.window');
      $identifier = $this->floodIdentifier($request);
      if (!$this->flood->isAllowed(self::FLOOD_EVENT, (int) $config->get('flood.limit'), $window, $identifier)) {
        return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_FLOOD, NULL);
      }
      $this->flood->register(self::FLOOD_EVENT, $window, $identifier);
    }

    if (!$request->isSecure() && !$config->get('allow_insecure')) {
      if ($genuine) {
        $this->logOnce((int) $id, ApplicationPasswordEvents::FAILURE_INSECURE, LogLevel::WARNING, 'Application password @id was refused because the request reached Drupal over plain HTTP. If a proxy or CDN handles HTTPS in front of this site, configure the reverse proxy settings in settings.php; the status report shows the address and scheme Drupal sees. Otherwise the password may have crossed the network unencrypted, and should be revoked and replaced. Logged at most once a day for each password.');
      }
      return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_INSECURE, $genuine ? $id : NULL);
    }

    if (!$genuine) {
      // Both get the same response; only the event tells them apart.
      return $this->refuse($request, $credentials, $id !== NULL ? ApplicationPasswordEvents::FAILURE_WRONG_SECRET : ApplicationPasswordEvents::FAILURE_INVALID, $id);
    }

    // From here the password is genuine: refusals are reported to the client
    // and the log, but never counted towards flood control.
    $application_password = $this->manager->load((int) $id);
    if ($application_password === NULL) {
      // Revoked between the check and the load.
      return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_INVALID, NULL);
    }
    $owner = $application_password->getOwnerAccount();
    if ($owner === NULL) {
      return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_ACCOUNT, $id);
    }
    if ($credentials->scheme === Credentials::BASIC && !$this->userNameMatches($owner, (string) $credentials->username)) {
      return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_USERNAME, $id);
    }
    if ($application_password->isExpired($this->time->getCurrentTime())) {
      return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_EXPIRED, $id);
    }
    if ($owner->isBlocked() || !$owner->hasPermission('use application passwords')) {
      return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_ACCOUNT, $id);
    }
    $allowed_ips = $application_password->getAllowedIps();
    if ($allowed_ips && !IpRange::matches($request->getClientIp(), $allowed_ips)) {
      return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_IP, $id);
    }
    $creator_cap = $this->creatorCap($application_password);
    if ($creator_cap === FALSE) {
      return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_CREATOR, $id);
    }

    $event = new ApplicationPasswordAuthenticatedEvent($application_password, $request);
    $this->eventDispatcher->dispatch($event, ApplicationPasswordEvents::AUTHENTICATED);
    if ($event->isDenied()) {
      return $this->refuse($request, $credentials, ApplicationPasswordEvents::FAILURE_DENIED, $id, (string) $event->getDenialReason());
    }

    $current = AuthenticatedApplicationPassword::fromEntity(
      $application_password,
      $owner,
      $credentials->scheme,
      $creator_cap === NULL ? NULL : $creator_cap['roles'],
      $creator_cap === NULL ? NULL : $creator_cap['permissions'],
    );
    $account = $this->buildSession($owner, $current);
    $request->attributes->set(CurrentApplicationPasswordInterface::REQUEST_ATTRIBUTE, $current);
    $request->attributes->set(self::ACCOUNT_ATTRIBUTE, $account);
    return $account;
  }

  /**
   * Returns what the creator of a password made for another account holds now.
   *
   * Such a password may never do more than its creator could at the time of
   * the request: losing a permission or a role takes it away from the
   * password on the next request, and losing "create application passwords
   * for other accounts" switches the password off until it is regained. The
   * creator's permissions are calculated like any permission check, so they
   * include every access policy and are cached by the creator's roles.
   *
   * @return array{roles: string[], permissions: string[]|null}|false|null
   *   NULL when the password was made by its owner or on the command line;
   *   FALSE when its creator is gone, blocked or may no longer create
   *   passwords for others; otherwise the creator's roles (with
   *   "authenticated") and permissions (NULL for all, as for an admin role).
   */
  protected function creatorCap(ApplicationPasswordInterface $application_password): array|false|null {
    $creator_id = $application_password->getCreatorId();
    if ($creator_id === NULL || $creator_id === (int) $application_password->getOwnerId()) {
      return NULL;
    }
    $creator = $application_password->getCreator();
    if ($creator === NULL || $creator->isBlocked()) {
      return FALSE;
    }
    $item = $this->accessPolicyProcessor->processAccessPolicies($creator)->getItem();
    $is_admin = $item !== FALSE && $item->isAdmin();
    $permissions = $item !== FALSE ? $item->getPermissions() : [];
    if (!$is_admin && !in_array(self::CREATE_FOR_OTHERS_PERMISSION, $permissions, TRUE)) {
      return FALSE;
    }
    return [
      'roles' => array_values(array_unique(array_merge([AccountInterface::AUTHENTICATED_ROLE], $creator->getRoles(TRUE)))),
      'permissions' => $is_admin ? NULL : array_values($permissions),
    ];
  }

  /**
   * Logs a message about a password at most once a day per reason.
   *
   * A forgotten client polling with an expired password, or one sent over
   * plain HTTP, would otherwise write a log entry on every request. The
   * throttle is a flood event per password and reason, which uninstall
   * clears.
   *
   * @param int $id
   *   The application password ID.
   * @param string $reason
   *   The refusal reason, one of the FAILURE_* constants.
   * @param string $level
   *   A PSR-3 log level.
   * @param string $message
   *   The message, with @id for the password ID.
   * @param array<string, string> $context
   *   Further placeholders.
   */
  protected function logOnce(int $id, string $reason, string $level, string $message, array $context = []): void {
    $identifier = 'pw-' . $id . '-' . $reason;
    if (!$this->flood->isAllowed(self::LOG_THROTTLE_EVENT, 1, self::LOG_THROTTLE_INTERVAL, $identifier)) {
      return;
    }
    $this->flood->register(self::LOG_THROTTLE_EVENT, self::LOG_THROTTLE_INTERVAL, $identifier);
    $this->logger->log($level, $message, ['@id' => (string) $id] + $context);
  }

  /**
   * {@inheritdoc}
   */
  public function appliesToRoutedRequest(Request $request, $authenticated): bool {
    $route = $request->attributes->get(RouteObjectInterface::ROUTE_OBJECT);
    $route_name = $request->attributes->get(RouteObjectInterface::ROUTE_NAME);
    if (!$route instanceof Route || !is_string($route_name)) {
      return FALSE;
    }
    // A refused password gets its own, more specific error from
    // AuthenticationFailureSubscriber rather than core's generic "method not
    // allowed on this route".
    if ($request->attributes->has(self::FAILURE_ATTRIBUTE)) {
      return TRUE;
    }
    $current = $request->attributes->get(CurrentApplicationPasswordInterface::REQUEST_ATTRIBUTE);
    if ($authenticated && $current instanceof AuthenticatedApplicationPassword) {
      return $this->routePolicy->allows($route_name, $route, $current);
    }
    return $this->routePolicy->acceptsRoute($route_name, $route);
  }

  /**
   * Builds the account the request runs as.
   *
   * Like core's cookie provider, a UserSession rather than the user entity:
   * its roles are the password's effective roles, so checks of the current
   * user's roles (hasRole(), Views role access, node grants keyed on roles)
   * see the scope. The user ID, name, email, time zone and languages are the
   * owner's, so ownership checks and authorship are unchanged.
   *
   * The user ID is passed on as the user entity has it, a string, as core's
   * own session and user entities do. Core compares it strictly in places
   * (Media's "own" permissions, workspace ownership, references to one's own
   * new files), and as an integer it never equalled an entity's owner ID.
   */
  protected function buildSession(UserInterface $owner, AuthenticatedApplicationPassword $current): UserSession {
    return new UserSession([
      'uid' => $owner->id(),
      'name' => $owner->getAccountName(),
      'mail' => $owner->getEmail(),
      'timezone' => $owner->getTimeZone(),
      'preferred_langcode' => $owner->getPreferredLangcode(FALSE),
      'preferred_admin_langcode' => $owner->getPreferredAdminLangcode(FALSE),
      'access' => $owner->getLastAccessedTime(),
      'roles' => $current->getEffectiveRoles(),
    ]);
  }

  /**
   * Parses the Authorization header into credentials of this module's format.
   */
  protected function extractCredentials(Request $request): ?Credentials {
    $password = $request->headers->get('PHP_AUTH_PW');
    if ($password !== NULL) {
      $token = Token::parse($password);
      return $token ? new Credentials(Credentials::BASIC, (string) $request->headers->get('PHP_AUTH_USER', ''), $token) : NULL;
    }
    $authorization = $request->headers->get('Authorization');
    if ($authorization === NULL || strncasecmp($authorization, 'Bearer ', 7) !== 0) {
      return NULL;
    }
    $token = Token::parse(substr($authorization, 7));
    if ($token === NULL || !$this->configFactory->get('application_passwords.settings')->get('accept_bearer')) {
      return NULL;
    }
    return new Credentials(Credentials::BEARER, NULL, $token);
  }

  /**
   * Whether the HTTP Basic user name names the password's owner.
   *
   * Like WordPress, the account name or email address is accepted, compared
   * without regard to case as Drupal compares names at login.
   */
  protected function userNameMatches(?UserInterface $owner, string $username): bool {
    if ($owner === NULL || $username === '') {
      return FALSE;
    }
    $username = mb_strtolower(trim($username));
    return $username === mb_strtolower((string) $owner->getAccountName())
      || ($owner->getEmail() !== NULL && $username === mb_strtolower($owner->getEmail()));
  }

  /**
   * Records a refusal and leaves the request anonymous.
   *
   * Every refusal dispatches AUTHENTICATION_FAILED. Only refusals of a
   * genuine password are logged here, at most once a day per password and
   * reason; made-up passwords, wrong secrets and flood refusals are not. The
   * messages carry the password ID and the reason only. (Core still logs
   * the error response itself, as it does for every 401, 403 and 429, and
   * records the client address and user ID with every entry.)
   *
   * @return null
   *   Always NULL, so callers can return it directly.
   */
  protected function refuse(Request $request, Credentials $credentials, string $reason, ?int $id, string $detail = ''): null {
    // Refusals of a genuine password are logged, at most once a day for each
    // reason. A wrong secret is not logged: the log write would make a real
    // identifier slower to refuse than a made-up one. The plain-HTTP warning
    // is logged by the caller, with its own advice.
    $silent = [ApplicationPasswordEvents::FAILURE_INSECURE, ApplicationPasswordEvents::FAILURE_WRONG_SECRET];
    if ($id !== NULL && !in_array($reason, $silent, TRUE)) {
      $this->logOnce($id, $reason, LogLevel::NOTICE, 'Application password @id refused: @reason@detail. Further refusals for this reason are not logged for a day.', [
        '@reason' => $reason,
        '@detail' => $detail === '' ? '' : ' (' . $detail . ')',
      ]);
    }
    $this->eventDispatcher->dispatch(
      new ApplicationPasswordAuthenticationFailedEvent($reason, $id, $request),
      ApplicationPasswordEvents::AUTHENTICATION_FAILED,
    );
    $window = (int) $this->configFactory->get('application_passwords.settings')->get('flood.window');
    $request->attributes->set(self::FAILURE_ATTRIBUTE, $this->buildException($credentials, $reason, $window));
    return NULL;
  }

  /**
   * Builds the exception a refused request ends with.
   *
   * 401s carry a challenge in the scheme the client used (RFC 7617 for Basic,
   * RFC 6750 for Bearer). An unrecognized password, or a wrong secret, is
   * just "invalid"; a genuine password learns why it was refused. The
   * Retry-After of a 429 is the whole flood window, an upper bound: flood
   * backends do not report when the oldest counted failure ages out.
   */
  protected function buildException(Credentials $credentials, string $reason, int $window): HttpExceptionInterface {
    return match ($reason) {
      ApplicationPasswordEvents::FAILURE_INSECURE => new AccessDeniedHttpException('Application passwords are only accepted over HTTPS.'),
      ApplicationPasswordEvents::FAILURE_FLOOD => new TooManyRequestsHttpException($window, 'Too many failed application password attempts from this address. Try again later.'),
      ApplicationPasswordEvents::FAILURE_EXPIRED => new UnauthorizedHttpException($this->challenge($credentials, 'The application password has expired'), 'This application password has expired.'),
      ApplicationPasswordEvents::FAILURE_ACCOUNT => new AccessDeniedHttpException('The account that owns this application password cannot use it.'),
      ApplicationPasswordEvents::FAILURE_CREATOR => new AccessDeniedHttpException('The account that created this application password can no longer grant it.'),
      ApplicationPasswordEvents::FAILURE_IP => new AccessDeniedHttpException('This application password cannot be used from this address.'),
      ApplicationPasswordEvents::FAILURE_DENIED => new AccessDeniedHttpException('This application password was refused for this request.'),
      default => new UnauthorizedHttpException($this->challenge($credentials, 'The application password is invalid or revoked'), 'Invalid application password.'),
    };
  }

  /**
   * Builds a WWW-Authenticate challenge in the scheme the client used.
   *
   * The realm is the site name reduced to printable ASCII, which is all an
   * HTTP header quoted string (and RFC 6750) allows.
   */
  protected function challenge(Credentials $credentials, string $description): string {
    $site_name = (string) $this->configFactory->get('system.site')->get('name');
    $realm = trim((string) preg_replace('/[^\x20-\x7E]+/', '', str_replace(['"', '\\'], '', $site_name)));
    if ($realm === '') {
      $realm = 'Drupal';
    }
    if ($credentials->scheme === Credentials::BEARER) {
      return sprintf('Bearer realm="%s", error="invalid_token", error_description="%s"', $realm, $description);
    }
    return sprintf('Basic realm="%s", charset="UTF-8"', $realm);
  }

  /**
   * Returns the flood identifier for the client's address.
   *
   * Prefixed so PrefixFloodInterface::clearByPrefix() can clear every entry
   * on uninstall. Per address, and only for failures that were not genuine
   * passwords, so no client can lock out another client's valid password.
   */
  protected function floodIdentifier(Request $request): string {
    return 'ip-' . $request->getClientIp();
  }

}
