<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\application_passwords\AuthenticatedApplicationPassword;
use Drupal\application_passwords\CurrentApplicationPasswordInterface;
use Drupal\application_passwords\Event\ApplicationPasswordAuthenticatedEvent;
use Drupal\application_passwords\Event\ApplicationPasswordAuthenticationFailedEvent;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\application_passwords\EventSubscriber\UsageSubscriber;
use Drupal\application_passwords\RoutePolicy;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Logger\RfcLogLevel;
use Drupal\Core\Routing\RouteObjectInterface;
use Drupal\user\Entity\Role;
use Drupal\user\RoleInterface;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\TerminateEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Symfony\Component\HttpKernel\Exception\UnauthorizedHttpException;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Routing\Route;

/**
 * Tests the authentication provider.
 */
#[CoversClass(ApplicationPasswordAuth::class)]
#[CoversClass(UsageSubscriber::class)]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class AuthenticationTest extends ApplicationPasswordsKernelTestBase {

  /**
   * Failure events seen, as [reason, password ID].
   *
   * @var array<int, array{string, int|null}>
   */
  protected array $failures = [];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->container->get('event_dispatcher')->addListener(ApplicationPasswordEvents::AUTHENTICATION_FAILED, function (ApplicationPasswordAuthenticationFailedEvent $event): void {
      $this->failures[] = [$event->getReason(), $event->getApplicationPasswordId()];
    });
  }

  /**
   * The provider only claims passwords in its own format.
   */
  public function testApplies(): void {
    $provider = $this->container->get('application_passwords.authentication');
    $token = Token::generate()->toString();

    $this->assertTrue($provider->applies($this->apiRequest($token, 'acme')));
    $this->assertTrue($provider->applies($this->apiRequest($token, NULL)));
    $this->assertFalse($provider->applies($this->apiRequest('an ordinary password', 'acme')), 'Left to basic_auth.');
    $this->assertFalse($provider->applies($this->apiRequest('eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln', NULL)), 'Left to OAuth.');
    $this->assertFalse($provider->applies(Request::create('https://example.test/')), 'No credentials.');
    $lowercase = Request::create('https://example.test/', 'GET', [], [], [], ['HTTP_AUTHORIZATION' => 'bearer ' . $token]);
    $this->assertTrue($provider->applies($lowercase), 'The scheme is case-insensitive.');

    $this->config('application_passwords.settings')->set('accept_bearer', FALSE)->save();
    $this->assertFalse($provider->applies($this->apiRequest($token, NULL)), 'Bearer tokens can be turned off.');
    $this->assertTrue($provider->applies($this->apiRequest($token, 'acme')));
  }

  /**
   * HTTP Basic and bearer tokens authenticate and record provenance.
   */
  public function testSuccess(): void {
    $owner = $this->createOwner([], 'Acme-Bot');
    $new = $this->createPassword($owner, ['route_groups' => ['mcp']]);
    $token = $new->getPassword();

    foreach (['Acme-Bot', 'acme-bot', 'ACME-BOT@EXAMPLE.TEST'] as $username) {
      $request = $this->apiRequest($token, $username);
      $account = $this->authenticate($request);
      $this->assertSame((int) $owner->id(), (int) $account?->id(), $username);
      $this->assertNull($this->getRefusal($request));
    }

    $request = $this->apiRequest($token, NULL);
    $this->assertSame((int) $owner->id(), (int) $this->authenticate($request)?->id());
    $current = $this->container->get(CurrentApplicationPasswordInterface::class)->get();
    $this->assertInstanceOf(AuthenticatedApplicationPassword::class, $current);
    $this->assertSame((int) $new->applicationPassword->id(), $current->id);
    $this->assertSame($new->applicationPassword->uuid(), $current->uuid);
    $this->assertSame('bearer', $current->scheme);
    $this->assertSame(['mcp'], $current->routeGroups);
    $this->assertSame([
      'type' => 'application_password',
      'id' => (int) $new->applicationPassword->id(),
      'uuid' => $new->applicationPassword->uuid(),
      'label' => 'Acme sync',
      'uid' => (int) $owner->id(),
      'created_by' => NULL,
    ], $current->toProvenance());
    $this->assertSame([], $this->failures);
  }

  /**
   * Every refusal leaves the request anonymous with the right error.
   */
  public function testRefusals(): void {
    $owner = $this->createOwner([], 'acme-bot');
    $token = $this->createPassword($owner)->getPassword();
    $time = $this->container->get('datetime.time');

    // Wrong secret for a real selector: reported with the password's ID.
    $id = (int) $this->manager->findByToken($token)?->id();
    $forged = substr($token, 0, 4 + Token::SELECTOR_LENGTH) . str_repeat('Q', Token::SECRET_LENGTH);
    $forged .= Token::checksum($forged);
    $this->assertRefused($this->apiRequest($forged, 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_WRONG_SECRET, $id);
    $request = $this->apiRequest($forged, NULL);
    $exception = $this->assertRefused($request, UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_WRONG_SECRET, $id);
    $this->assertSame('Bearer realm="Acme Widgets", error="invalid_token", error_description="The application password is invalid or revoked"', $exception->getHeaders()['WWW-Authenticate']);
    // A selector that does not exist.
    $this->assertRefused($this->apiRequest(Token::generate()->toString(), 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_INVALID, NULL);

    // Wrong user name: recognized, so the password ID is reported.
    $exception = $this->assertRefused($this->apiRequest($token, 'northwind'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_USERNAME, $id);
    $this->assertSame('Basic realm="Acme Widgets", charset="UTF-8"', $exception->getHeaders()['WWW-Authenticate']);
    $this->assertRefused($this->apiRequest($token, ''), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_USERNAME, $id);

    // Plain HTTP is refused. A genuine password sent that way is reported by
    // ID, at most once a day, and not counted towards the flood limit. A
    // client claiming HTTPS through X-Forwarded-Proto is not believed unless
    // the site trusts it as a reverse proxy.
    $logger = new CollectingLogger();
    $this->container->get('logger.factory')->addLogger($logger, RfcLogLevel::DEBUG);
    $this->assertRefused($this->apiRequest($token, 'acme-bot', FALSE), AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_INSECURE, $id);
    $this->assertRefused($this->apiRequest(Token::generate()->toString(), 'acme-bot', FALSE), AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_INSECURE, NULL);
    $forged_proto = $this->apiRequest($token, 'acme-bot', FALSE);
    $forged_proto->headers->set('X-Forwarded-Proto', 'https');
    $this->assertRefused($forged_proto, AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_INSECURE, $id);
    $this->assertRefused($this->apiRequest($token, 'acme-bot', FALSE), AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_INSECURE, $id);
    $warnings = $logger->matching('over plain HTTP');
    $this->assertCount(1, $warnings, 'Three plain-HTTP uses, one warning.');
    $this->assertStringContainsString("Application password $id was refused", $warnings[0]);
    $this->assertStringContainsString('reverse proxy settings', $warnings[0]);
    $this->assertStringContainsString('may have crossed the network unencrypted', $warnings[0]);
    $this->config('application_passwords.settings')->set('allow_insecure', TRUE)->save();
    $this->assertNotNull($this->authenticate($this->apiRequest($token, 'acme-bot', FALSE)));
    $this->config('application_passwords.settings')->set('allow_insecure', FALSE)->save();

    // An IP limit.
    $limited = $this->createPassword($owner, ['allowed_ips' => ['198.51.100.0/24']], 'Limited')->getPassword();
    $limited_id = (int) $this->manager->findByToken($limited)?->id();
    $this->assertNotNull($this->authenticate($this->apiRequest($limited, 'acme-bot', TRUE, '198.51.100.7')));
    $this->assertRefused($this->apiRequest($limited, 'acme-bot', TRUE, '203.0.113.10'), AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_IP, $limited_id);

    // A subscriber can refuse.
    $deny = static function (ApplicationPasswordAuthenticatedEvent $event): void {
      if ($event->getRequest()->headers->has('X-Acme-Freeze')) {
        $event->deny('change freeze');
      }
    };
    $this->container->get('event_dispatcher')->addListener(ApplicationPasswordEvents::AUTHENTICATED, $deny);
    $frozen = $this->apiRequest($token, 'acme-bot');
    $frozen->headers->set('X-Acme-Freeze', '1');
    $this->assertRefused($frozen, AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_DENIED, $id);
    $this->container->get('event_dispatcher')->removeListener(ApplicationPasswordEvents::AUTHENTICATED, $deny);

    // The owner losing the permission switches passwords off, not deletes.
    $role_id = $owner->getRoles(TRUE)[0];
    $role = Role::load($role_id);
    $this->assertInstanceOf(RoleInterface::class, $role);
    $role->revokePermission('use application passwords')->save();
    $this->assertRefused($this->apiRequest($token, 'acme-bot'), AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_ACCOUNT, $id);
    $role->grantPermission('use application passwords')->save();
    $this->assertNotNull($this->authenticate($this->apiRequest($token, 'acme-bot')));

    // Expired, a second after the expiry.
    $expiring = $this->createPassword($owner, ['expires' => $time->getCurrentTime() + 3600], 'Expiring')->getPassword();
    $expiring_id = (int) $this->manager->findByToken($expiring)?->id();
    $this->assertNotNull($this->authenticate($this->apiRequest($expiring, 'acme-bot')));
    AdjustableTime::$offset = 3600;
    $exception = $this->assertRefused($this->apiRequest($expiring, 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_EXPIRED, $expiring_id);
    $this->assertSame('This application password has expired.', $exception->getMessage());
  }

  /**
   * Revocation and blocking take effect on the very next request.
   *
   * The entity is loaded (and its persistent cache warmed) by a successful
   * request first, so a stale cache would let the revoked password through.
   */
  public function testRevocationTakesEffectOnNextRequest(): void {
    $owner = $this->createOwner([], 'acme-bot');
    $new = $this->createPassword($owner);
    $token = $new->getPassword();

    $this->assertNotNull($this->authenticate($this->apiRequest($token, 'acme-bot')));
    $this->assertNotNull($this->authenticate($this->apiRequest($token, 'acme-bot')));
    $this->manager->revoke($new->applicationPassword, ApplicationPasswordEvents::REASON_OWNER);
    $this->assertRefused($this->apiRequest($token, 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_INVALID, NULL);

    $second = $this->createPassword($owner, [], 'Second')->getPassword();
    $this->assertNotNull($this->authenticate($this->apiRequest($second, 'acme-bot')));
    $owner->block()->save();
    $this->assertRefused($this->apiRequest($second, 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_INVALID, NULL);
    $this->assertSame(0, $this->manager->countForUser((int) $owner->id()), 'Blocking revoked the passwords.');
  }

  /**
   * Accounts blocked without the entity API are still refused.
   *
   * Blocking through the entity API revokes the passwords, so the request
   * above never reaches the status checks. A status changed straight in the
   * database (a bulk SQL update, an import) runs no hook: only the checks
   * made on every request stand between the password and the account.
   */
  public function testAccountsBlockedBehindTheEntityApi(): void {
    $owner = $this->createOwner(['access content'], 'acme-bot');
    $creator = $this->createOwner([ApplicationPasswordAuth::CREATE_FOR_OTHERS_PERMISSION, 'access content'], 'acme-support');
    $own = $this->createPassword($owner);
    $made = $this->manager->create($owner, 'Made by support', ['notify' => FALSE], $creator);
    $this->assertNotNull($this->authenticate($this->apiRequest($own->getPassword(), 'acme-bot')));
    $this->assertNotNull($this->authenticate($this->apiRequest($made->getPassword(), 'acme-bot')));

    $this->blockBehindEntityApi((int) $creator->id());
    $this->assertRefused($this->apiRequest($made->getPassword(), 'acme-bot'), AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_CREATOR, (int) $made->applicationPassword->id());
    $this->assertNotNull($this->authenticate($this->apiRequest($own->getPassword(), 'acme-bot')), "The owner's own password does not depend on the creator.");

    $this->blockBehindEntityApi((int) $owner->id());
    $this->assertRefused($this->apiRequest($own->getPassword(), 'acme-bot'), AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_ACCOUNT, (int) $own->applicationPassword->id());
    $this->assertSame(2, $this->manager->countForUser((int) $owner->id()), 'Nothing was revoked: no hook ran.');
  }

  /**
   * Blocks an account straight in the database, as a bulk update would.
   */
  protected function blockBehindEntityApi(int $uid): void {
    $this->container->get('database')->update('users_field_data')
      ->fields(['status' => 0])
      ->condition('uid', $uid)
      ->execute();
    $this->container->get('entity_type.manager')->getStorage('user')->resetCache([$uid]);
  }

  /**
   * Use is recorded when a request ends, and only if it succeeded.
   *
   * A request the route refused, or that failed, authenticated all the same;
   * it must not show as a use.
   */
  public function testOnlySuccessfulRequestsAreRecordedAsUse(): void {
    $owner = $this->createOwner([], 'acme-bot');
    $new = $this->createPassword($owner);
    $storage = $this->container->get('entity_type.manager')->getStorage('application_password');
    $stored = static function () use ($storage, $new): ApplicationPasswordInterface {
      $entity = $storage->loadUnchanged((int) $new->applicationPassword->id());
      assert($entity instanceof ApplicationPasswordInterface);
      return $entity;
    };
    $terminate = function (Request $request, int $status): void {
      $event = new TerminateEvent($this->container->get('http_kernel'), $request, new Response('', $status));
      $this->container->get('event_dispatcher')->dispatch($event, KernelEvents::TERMINATE);
    };

    $request = $this->apiRequest($new->getPassword(), 'acme-bot', TRUE, '198.51.100.7');
    $this->assertNotNull($this->authenticate($request));
    foreach ([403, 404, 500] as $status) {
      $terminate($request, $status);
      $this->assertNull($stored()->getLastUsedTime(), "A request that ended with $status is not a use.");
    }

    // A request without a password, and one whose password was refused.
    $anonymous = Request::create('https://example.test/api');
    $this->makeMainRequest($anonymous);
    $terminate($anonymous, 200);
    $refused = $this->apiRequest($new->getPassword(), 'northwind', TRUE, '198.51.100.7');
    $this->assertNull($this->authenticate($refused));
    $terminate($refused, 200);
    $this->assertNull($stored()->getLastUsedTime());

    $request = $this->apiRequest($new->getPassword(), 'acme-bot', TRUE, '198.51.100.7');
    $this->assertNotNull($this->authenticate($request));
    $terminate($request, 200);
    $this->assertSame($this->container->get('datetime.time')->getCurrentTime(), $stored()->getLastUsedTime());
    $this->assertSame('198.51.100.7', $stored()->getLastUsedIp());
  }

  /**
   * A trusted reverse proxy's X-Forwarded-Proto is believed.
   */
  public function testTrustedProxyHttps(): void {
    $owner = $this->createOwner([], 'acme-bot');
    $token = $this->createPassword($owner)->getPassword();
    $request = $this->apiRequest($token, 'acme-bot', FALSE, '10.0.0.5');
    $request->headers->set('X-Forwarded-Proto', 'https');
    $request->headers->set('X-Forwarded-For', '203.0.113.77');
    // What ReverseProxyMiddleware does when $settings['reverse_proxy'] is on.
    Request::setTrustedProxies(['10.0.0.5'], Request::HEADER_X_FORWARDED_FOR | Request::HEADER_X_FORWARDED_PROTO);
    try {
      $this->assertTrue($request->isSecure());
      $this->assertSame('203.0.113.77', $request->getClientIp());
      $this->assertNotNull($this->authenticate($request));
    }
    finally {
      Request::setTrustedProxies([], 0);
    }
  }

  /**
   * Flood control never locks a genuine password out, and is no oracle.
   *
   * Wrong secrets for real passwords and made-up passwords share one budget
   * per address and get the same answers, so the responses never tell a
   * client whether an identifier it has seen still exists. A correct
   * password passes whatever the budget says, and refusals of genuine
   * passwords (expired here) are not counted.
   */
  public function testFloodControl(): void {
    $this->config('application_passwords.settings')->set('flood.limit', 4)->save();
    $owner = $this->createOwner([], 'acme-bot');
    $token = $this->createPassword($owner)->getPassword();
    $id = (int) $this->manager->findByToken($token)?->id();
    $wrong_secret = substr($token, 0, 4 + Token::SELECTOR_LENGTH) . str_repeat('Z', Token::SECRET_LENGTH);
    $wrong_secret .= Token::checksum($wrong_secret);

    // Before the limit: the same 401 for a made-up password and a wrong
    // secret, only the event and the log tell them apart.
    $invalid = $this->assertRefused($this->apiRequest(Token::generate()->toString(), 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_INVALID, NULL);
    $wrong = $this->assertRefused($this->apiRequest($wrong_secret, 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_WRONG_SECRET, $id);
    $this->assertSame($invalid->getMessage(), $wrong->getMessage());
    $this->assertSame($invalid->getHeaders(), $wrong->getHeaders());
    // Made-up passwords over plain HTTP count as well.
    $this->assertRefused($this->apiRequest(Token::generate()->toString(), 'acme-bot', FALSE), AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_INSECURE, NULL);
    $this->assertRefused($this->apiRequest(Token::generate()->toString(), 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_INVALID, NULL);

    // The budget of four is spent by both kinds together; past it, both get
    // the same 429.
    $invalid = $this->assertRefused($this->apiRequest(Token::generate()->toString(), 'acme-bot'), TooManyRequestsHttpException::class, 429, ApplicationPasswordEvents::FAILURE_FLOOD, NULL);
    $wrong = $this->assertRefused($this->apiRequest($wrong_secret, 'acme-bot'), TooManyRequestsHttpException::class, 429, ApplicationPasswordEvents::FAILURE_FLOOD, NULL);
    $this->assertSame($invalid->getMessage(), $wrong->getMessage());
    $this->assertSame(3600, $wrong->getHeaders()['Retry-After']);
    $this->assertNotNull($this->authenticate($this->apiRequest($token, 'acme-bot')), 'A genuine password is never locked out.');

    // Refusals of a genuine password are never counted: an expired password
    // polling many times leaves its address's budget untouched.
    $expiring = $this->createPassword($owner, ['expires' => $this->container->get('datetime.time')->getCurrentTime() + 60], 'Expiring')->getPassword();
    AdjustableTime::$offset = 120;
    for ($i = 0; $i < 10; $i++) {
      $this->assertRefused($this->apiRequest($expiring, 'acme-bot', TRUE, '198.51.100.40'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_EXPIRED, (int) $this->manager->findByToken($expiring)?->id());
    }
    $this->assertRefused($this->apiRequest($wrong_secret, 'acme-bot', TRUE, '198.51.100.40'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_WRONG_SECRET, $id);
  }

  /**
   * Refusals of genuine passwords are logged once a day; wrong secrets never.
   *
   * A forgotten client polling with an expired password would otherwise log
   * on every request. A wrong secret is not logged at all, so a real
   * identifier is refused as fast as a made-up one, but its event is kept.
   */
  public function testRefusalNoticesAreThrottled(): void {
    $logger = new CollectingLogger();
    $this->container->get('logger.factory')->addLogger($logger, RfcLogLevel::DEBUG);
    $owner = $this->createOwner([], 'acme-bot');
    $now = $this->container->get('datetime.time')->getCurrentTime();
    $expiring = $this->createPassword($owner, ['expires' => $now + 60], 'Expiring');
    $limited = $this->createPassword($owner, ['allowed_ips' => ['198.51.100.0/24']], 'Limited');
    $token = $this->createPassword($owner)->getPassword();
    $id = (int) $this->manager->findByToken($token)?->id();
    $wrong_secret = substr($token, 0, 4 + Token::SELECTOR_LENGTH) . str_repeat('Z', Token::SECRET_LENGTH);
    $wrong_secret .= Token::checksum($wrong_secret);
    AdjustableTime::$offset = 120;

    for ($i = 0; $i < 3; $i++) {
      $this->assertRefused($this->apiRequest($expiring->getPassword(), 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_EXPIRED, (int) $expiring->applicationPassword->id());
      $this->assertRefused($this->apiRequest($limited->getPassword(), 'acme-bot'), AccessDeniedHttpException::class, 403, ApplicationPasswordEvents::FAILURE_IP, (int) $limited->applicationPassword->id());
      // The event is kept for a wrong secret; only the log entry is not.
      $this->assertRefused($this->apiRequest($wrong_secret, 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_WRONG_SECRET, $id);
    }
    $this->assertCount(1, $logger->matching('Application password ' . $expiring->applicationPassword->id() . ' refused: expired.'));
    $this->assertCount(1, $logger->matching('Application password ' . $limited->applicationPassword->id() . ' refused: ip_not_allowed.'));
    $this->assertSame([], $logger->matching('Application password ' . $id . ' refused'));
    $this->assertSame([], $logger->matching(ApplicationPasswordEvents::FAILURE_WRONG_SECRET));
  }

  /**
   * Authentication never touches the slow password hashing service.
   *
   * Core's password service costs about 215 ms per check at PHP 8.4's
   * default bcrypt cost; this proves no API request pays it.
   */
  public function testPasswordServiceIsNeverUsed(): void {
    $owner = $this->createOwner([], 'acme-bot');
    $token = $this->createPassword($owner)->getPassword();
    CountingPassword::$calls = ['hash' => 0, 'check' => 0, 'needsRehash' => 0];
    for ($i = 0; $i < 20; $i++) {
      $this->assertNotNull($this->authenticate($this->apiRequest($token, 'acme-bot')));
    }
    $this->assertRefused($this->apiRequest(Token::generate()->toString(), 'acme-bot'), UnauthorizedHttpException::class, 401, ApplicationPasswordEvents::FAILURE_INVALID, NULL);
    $this->assertSame(['hash' => 0, 'check' => 0, 'needsRehash' => 0], CountingPassword::$calls);
  }

  /**
   * The route filter: where a password is allowed after routing.
   */
  public function testRouteFilter(): void {
    $owner = $this->createOwner([], 'acme-bot');
    $any = $this->createPassword($owner, [], 'Any')->getPassword();
    $jsonapi_only = $this->createPassword($owner, ['route_groups' => ['jsonapi']], 'JSON:API only')->getPassword();
    $provider = $this->container->get('application_passwords.authentication');

    $routed = function (string $token, string $route_name, Route $route): Request {
      $request = $this->apiRequest($token, 'acme-bot');
      $this->authenticate($request);
      $request->attributes->set(RouteObjectInterface::ROUTE_NAME, $route_name);
      $request->attributes->set(RouteObjectInterface::ROUTE_OBJECT, $route);
      return $request;
    };
    $api = new Route('/api', [], [], ['_auth' => ['application_passwords']]);
    $page = new Route('/page');
    // JSON:API lists every authentication provider on its routes.
    $jsonapi = new Route('/jsonapi/node/article', [], [], ['_auth' => ['basic_auth', 'application_passwords', 'cookie']]);

    $this->assertTrue($provider->appliesToRoutedRequest($routed($any, 'custom.api', $api), TRUE));
    $this->assertFalse($provider->appliesToRoutedRequest($routed($any, 'custom.page', $page), TRUE));
    $this->assertFalse($provider->appliesToRoutedRequest($routed($any, 'user.login', $api), TRUE));
    $this->assertTrue($provider->appliesToRoutedRequest($routed($jsonapi_only, 'jsonapi.node--article.collection', $jsonapi), TRUE));
    $this->assertFalse($provider->appliesToRoutedRequest($routed($jsonapi_only, 'custom.api', $api), TRUE));
    $this->assertTrue($provider->appliesToRoutedRequest($routed($jsonapi_only, RoutePolicy::INTROSPECT_ROUTE, $api), TRUE));

    // A refused password lets its own error through rather than core's.
    $refused = $routed(Token::generate()->toString(), 'custom.page', $page);
    $this->assertNotNull($this->getRefusal($refused));
    $this->assertTrue($provider->appliesToRoutedRequest($refused, TRUE));

    // Unauthenticated: whether the route accepts application passwords.
    $anonymous = Request::create('https://example.test/api');
    $anonymous->attributes->set(RouteObjectInterface::ROUTE_NAME, 'custom.api');
    $anonymous->attributes->set(RouteObjectInterface::ROUTE_OBJECT, $api);
    $this->assertTrue($provider->appliesToRoutedRequest($anonymous, FALSE));
    $this->assertFalse($provider->appliesToRoutedRequest(Request::create('https://example.test/'), FALSE), 'No route.');
  }

  /**
   * Asserts that authentication refused a request in a particular way.
   *
   * @param \Symfony\Component\HttpFoundation\Request $request
   *   The request.
   * @param class-string<\Throwable> $class
   *   The expected exception class.
   * @param int $status
   *   The expected HTTP status.
   * @param string $reason
   *   The expected failure reason.
   * @param int|null $id
   *   The expected recognized password ID.
   */
  protected function assertRefused(Request $request, string $class, int $status, string $reason, ?int $id): HttpExceptionInterface {
    $this->failures = [];
    $this->assertNull($this->authenticate($request));
    $this->assertNull($this->container->get(CurrentApplicationPasswordInterface::class)->get());
    $exception = $this->getRefusal($request);
    $this->assertInstanceOf($class, $exception);
    $this->assertInstanceOf(HttpExceptionInterface::class, $exception);
    $this->assertSame($status, $exception->getStatusCode());
    $this->assertSame([[$reason, $id]], $this->failures);
    return $exception;
  }

}
