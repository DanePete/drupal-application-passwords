<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Functional;

use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\NewApplicationPassword;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Url;
use Drupal\Tests\BrowserTestBase;
use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Psr\Http\Message\ResponseInterface;

/**
 * Tests application passwords end to end over HTTP.
 *
 * The test site is reached over plain HTTP, so most tests allow it; the
 * HTTPS rule has its own test.
 */
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class HttpAuthenticationTest extends BrowserTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'application_passwords',
    'application_passwords_test',
    'basic_auth',
    'page_cache',
    'dynamic_page_cache',
    'jsonapi',
    'serialization',
  ];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * The password owner.
   */
  protected UserInterface $owner;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $owner = $this->drupalCreateUser(['use application passwords', 'access site reports', 'access user profiles'], 'acme-bot');
    $owner->setEmail('acme-bot@example.test')->save();
    $this->owner = $owner;
    $this->config('application_passwords.settings')->set('allow_insecure', TRUE)->save();
    $this->config('jsonapi.settings')->set('read_only', FALSE)->save();
    $this->config('system.site')->set('name', 'Acme')->save();
  }

  /**
   * HTTP Basic and bearer tokens both authenticate, without a session.
   */
  public function testBasicAndBearer(): void {
    $new = $this->createPassword();

    $response = $this->request('GET', '/application-passwords-test/whoami', $this->basic($new));
    $this->assertSame(200, $response->getStatusCode());
    $body = $this->json($response);
    $this->assertSame((int) $this->owner->id(), $body['uid']);
    $this->assertSame($new->applicationPassword->uuid(), $body['provenance']['uuid']);
    $this->assertSame([], $response->getHeader('Set-Cookie'), 'No session is started.');
    $this->assertStringContainsString('private', $response->getHeaderLine('Cache-Control'));

    $response = $this->request('GET', '/application-passwords-test/whoami', $this->bearer($new));
    $this->assertSame(200, $response->getStatusCode());
    $this->assertSame((int) $this->owner->id(), $this->json($response)['uid']);

    // The email address works as the user name too.
    $by_email = [RequestOptions::AUTH => ['ACME-BOT@example.test', $new->getPassword()]];
    $response = $this->request('GET', '/application-passwords-test/whoami', $by_email);
    $this->assertSame(200, $response->getStatusCode());
  }

  /**
   * Core basic_auth keeps working for account passwords on the same routes.
   */
  public function testCoexistsWithBasicAuth(): void {
    $new = $this->createPassword();
    $this->owner->setPassword('acme account passphrase')->save();
    // Changing the password revoked it, as configured; make another.
    $new = $this->createPassword('After the change');

    $account_password = [RequestOptions::AUTH => ['acme-bot', 'acme account passphrase']];
    $response = $this->request('GET', '/application-passwords-test/basic', $account_password);
    $this->assertSame(200, $response->getStatusCode());
    $this->assertNull($this->json($response)['provenance'], 'basic_auth authenticated it.');

    $response = $this->request('GET', '/application-passwords-test/basic', $this->basic($new));
    $this->assertSame(200, $response->getStatusCode());
    $this->assertSame($new->applicationPassword->uuid(), $this->json($response)['provenance']['uuid']);

    // basic_auth's account password is not accepted where only application
    // passwords are.
    $response = $this->request('GET', '/application-passwords-test/whoami', $account_password);
    $this->assertSame(403, $response->getStatusCode());
  }

  /**
   * Refusals carry the right status and challenge.
   */
  public function testRefusals(): void {
    $new = $this->createPassword();
    $wrong = substr($new->getPassword(), 0, 16) . str_repeat('x', 32);
    $wrong .= Token::checksum($wrong);

    $wrong_basic = [RequestOptions::AUTH => ['acme-bot', $wrong]];
    $response = $this->request('GET', '/application-passwords-test/whoami', $wrong_basic);
    $this->assertSame(401, $response->getStatusCode());
    $this->assertSame('Basic realm="Acme", charset="UTF-8"', $response->getHeaderLine('WWW-Authenticate'));

    $response = $this->request('GET', '/application-passwords-test/whoami', [RequestOptions::HEADERS => ['Authorization' => 'Bearer ' . $wrong]]);
    $this->assertSame(401, $response->getStatusCode());
    $this->assertStringStartsWith('Bearer realm="Acme", error="invalid_token"', $response->getHeaderLine('WWW-Authenticate'));

    // A JSON:API client gets a JSON:API error document.
    $response = $this->request('GET', '/jsonapi/user/user', $wrong_basic);
    $this->assertSame(401, $response->getStatusCode());
    $this->assertStringContainsString('application/vnd.api+json', $response->getHeaderLine('Content-Type'));
    $this->assertSame('401', (string) $this->json($response)['errors'][0]['status']);
    $this->assertNotSame('', $response->getHeaderLine('WWW-Authenticate'));

    // Plain HTTP, allowed only by the test setup, is refused. (A forged
    // X-Forwarded-Proto is covered by the kernel test: the web server here,
    // like any TLS-terminating proxy setup, maps that header itself.)
    $this->config('application_passwords.settings')->set('allow_insecure', FALSE)->save();
    $response = $this->request('GET', '/application-passwords-test/whoami?_format=json', $this->basic($new));
    $this->assertSame(403, $response->getStatusCode());
    $this->assertSame('Application passwords are only accepted over HTTPS.', $this->json($response)['message']);
  }

  /**
   * Failures from one address are throttled; a valid password never is.
   */
  public function testFloodControl(): void {
    $this->config('application_passwords.settings')->set('flood.limit', 2)->save();
    $new = $this->createPassword();
    $revoked = $this->createPassword('Revoked');
    $this->manager()->revoke($revoked->applicationPassword, 'owner');

    $this->assertSame(401, $this->request('GET', '/application-passwords-test/whoami', $this->basic($revoked))->getStatusCode());
    $this->assertSame(401, $this->request('GET', '/application-passwords-test/whoami', $this->basic($revoked))->getStatusCode());
    $response = $this->request('GET', '/application-passwords-test/whoami', $this->basic($revoked));
    $this->assertSame(429, $response->getStatusCode());
    $this->assertSame('3600', $response->getHeaderLine('Retry-After'));
    // The same address with a valid password is never turned away.
    $this->assertSame(200, $this->request('GET', '/application-passwords-test/whoami', $this->basic($new))->getStatusCode());
  }

  /**
   * Passwords never open the site UI or reach the account's credentials.
   */
  public function testNoWayIntoTheSiteUi(): void {
    $new = $this->createPassword();
    $uid = $this->owner->id();

    // Ordinary pages, account pages and admin pages refuse the password.
    $paths = [
      '/application-passwords-test/html',
      "/user/$uid/edit",
      '/admin/people/application-passwords',
      "/user/$uid/application-passwords/add",
    ];
    foreach ($paths as $path) {
      $response = $this->request('GET', $path, $this->basic($new));
      $this->assertSame(403, $response->getStatusCode(), $path);
    }
    // The login page sends signed-in users to their account page, which
    // refuses the password in turn.
    $response = $this->request('GET', '/user/login', $this->basic($new));
    $this->assertSame(302, $response->getStatusCode());
    // The redirect is absolute and already carries any base path (drupal.org's
    // CI serves the site from /web), so it is requested exactly as sent.
    $account_page = $response->getHeaderLine('Location');
    $this->assertNotSame('', $account_page);
    $options = $this->basic($new) + [RequestOptions::HTTP_ERRORS => FALSE, RequestOptions::ALLOW_REDIRECTS => FALSE];
    $this->assertSame(403, $this->getHttpClient()->request('GET', $account_page, $options)->getStatusCode(), $account_page);

    // The login form does not take it as a password.
    $this->drupalGet('/user/login');
    $this->submitForm(['name' => 'acme-bot', 'pass' => $new->getPassword()], 'Log in');
    $this->assertSession()->pageTextContains('Unrecognized username or password.');

    // JSON:API cannot change the password or email address.
    $this->assertSame(200, $this->request('GET', "/jsonapi/user/user/{$this->owner->uuid()}", $this->basic($new))->getStatusCode());
    $changes = [
      'pass' => ['existing' => 'irrelevant', 'value' => 'northwind takeover'],
      'mail' => 'attacker@example.test',
    ];
    foreach ($changes as $field => $value) {
      $document = [
        'data' => [
          'type' => 'user--user',
          'id' => $this->owner->uuid(),
          'attributes' => [$field => $value],
        ],
      ];
      $response = $this->request('PATCH', "/jsonapi/user/user/{$this->owner->uuid()}", $this->basic($new) + [
        RequestOptions::HEADERS => [
          'Content-Type' => 'application/vnd.api+json',
          'Accept' => 'application/vnd.api+json',
        ],
        RequestOptions::BODY => json_encode($document),
      ]);
      $this->assertSame(403, $response->getStatusCode(), $field);
    }
    $this->assertSame('acme-bot@example.test', $this->reloadOwner()->getEmail());
  }

  /**
   * Route groups and permission limits apply on real requests.
   */
  public function testScopes(): void {
    $this->config('application_passwords.settings')->set('route_groups.acme', [
      'label' => 'Acme',
      'routes' => ['application_passwords_test.grouped'],
      'accept' => 'always',
    ])->save();
    $acme_only = $this->createPassword('Acme only', ['route_groups' => ['acme']]);
    $any = $this->createPassword('Any');
    $no_reports = $this->createPassword('No reports', ['permissions' => ['use application passwords']]);

    // An always-accept group works on a route that lists only cookies.
    $this->assertSame(200, $this->request('GET', '/application-passwords-test/grouped', $this->basic($acme_only))->getStatusCode());
    $this->assertSame(200, $this->request('GET', '/application-passwords-test/grouped', $this->basic($any))->getStatusCode());
    // Outside its group the limited password is refused.
    $this->assertSame(403, $this->request('GET', '/application-passwords-test/whoami', $this->basic($acme_only))->getStatusCode());
    $this->assertSame(403, $this->request('GET', '/jsonapi/user/user', $this->basic($acme_only))->getStatusCode());
    // But it may always inspect itself.
    $this->assertSame(200, $this->request('GET', '/application-passwords/introspect', $this->basic($acme_only))->getStatusCode());

    // Permission limits.
    $this->assertSame(200, $this->request('GET', '/application-passwords-test/reports', $this->basic($any))->getStatusCode());
    $this->assertSame(403, $this->request('GET', '/application-passwords-test/reports', $this->basic($no_reports))->getStatusCode());
    $this->assertFalse($this->json($this->request('GET', '/application-passwords-test/whoami', $this->basic($no_reports)))['reports']);
  }

  /**
   * Page Cache and Dynamic Page Cache never mix credentials up.
   */
  public function testCachesStayIsolated(): void {
    $any = $this->createPassword('Any');
    $no_reports = $this->createPassword('No reports', ['permissions' => ['use application passwords']]);
    $path = '/application-passwords-test/cached';

    // Anonymous visitors prime the page cache.
    $this->assertFalse($this->json($this->request('GET', $path))['authenticated']);
    $response = $this->request('GET', $path);
    $this->assertSame('HIT', $response->getHeaderLine('X-Drupal-Cache'));

    // An application password is never served, nor stored as, that page.
    $response = $this->request('GET', $path, $this->basic($any));
    $this->assertTrue($this->json($response)['authenticated']);
    $this->assertNotSame('HIT', $response->getHeaderLine('X-Drupal-Cache'));
    $this->assertStringContainsString('private', $response->getHeaderLine('Cache-Control'));
    $this->assertFalse($this->json($this->request('GET', $path))['authenticated'], 'Anonymous still gets the anonymous page.');

    // An unlimited password shares Dynamic Page Cache entries as usual.
    $this->assertTrue($this->json($this->request('GET', $path, $this->basic($any)))['reports']);
    $this->assertSame('HIT', $this->request('GET', $path, $this->basic($any))->getHeaderLine('X-Drupal-Dynamic-Cache'));

    // A limited password gets its own Dynamic Page Cache entries: it sees
    // only its own permissions, and never the owner's cached response.
    $response = $this->request('GET', $path, $this->basic($no_reports));
    $this->assertSame('MISS', $response->getHeaderLine('X-Drupal-Dynamic-Cache'));
    $this->assertFalse($this->json($response)['reports']);
    $response = $this->request('GET', $path, $this->basic($no_reports));
    $this->assertSame('HIT', $response->getHeaderLine('X-Drupal-Dynamic-Cache'));
    $this->assertFalse($this->json($response)['reports']);
    $this->assertTrue($this->json($this->request('GET', $path, $this->basic($any)))['reports']);
  }

  /**
   * Accounts cannot be deleted or cancelled through an application password.
   */
  public function testNoAccountCancellation(): void {
    $role = $this->owner->getRoles(TRUE)[0];
    Role::load($role)?->grantPermission('cancel account')->save();
    $new = $this->createPassword();
    $response = $this->request('DELETE', "/jsonapi/user/user/{$this->owner->uuid()}", $this->basic($new));
    $this->assertSame(403, $response->getStatusCode());
    $this->assertFalse($this->reloadOwner()->isBlocked());
    $this->assertSame(1, $this->manager()->countForUser((int) $this->owner->id()));
  }

  /**
   * A route group set to "never" keeps passwords off JSON:API.
   */
  public function testJsonApiCanBeTurnedOff(): void {
    $new = $this->createPassword();
    $path = "/jsonapi/user/user/{$this->owner->uuid()}";
    $this->assertSame(200, $this->request('GET', $path, $this->basic($new))->getStatusCode());
    $this->config('application_passwords.settings')->set('route_groups.jsonapi.accept', 'never')->save();
    $this->assertSame(403, $this->request('GET', $path, $this->basic($new))->getStatusCode());
    $this->assertSame(200, $this->request('GET', '/application-passwords-test/whoami', $this->basic($new))->getStatusCode(), 'Other routes are unaffected.');
    $this->config('application_passwords.settings')->set('require_route_group', TRUE)->save();
    $this->assertSame(403, $this->request('GET', '/application-passwords-test/whoami', $this->basic($new))->getStatusCode(), 'Ungrouped routes refuse when groups are required.');
  }

  /**
   * The account page names the APIs that accept passwords here, no others.
   *
   * The shipped route groups include GraphQL and MCP, whose modules are not
   * installed, and REST, which has no resource here: none of them is an API
   * a password works on. Nor is JSON:API once its group is set to "never".
   */
  public function testUsageNamesOnlyAcceptingApis(): void {
    $this->drupalLogin($this->owner);
    $page = "/user/{$this->owner->id()}/application-passwords";
    $this->drupalGet($page);
    $this->assertSession()->pageTextContains('This site accepts application passwords for: JSON:API.');
    $this->assertSession()->pageTextContains('A client can check which password it is using at');

    $this->config('application_passwords.settings')->set('route_groups.jsonapi.accept', 'never')->save();
    $this->drupalGet($page);
    $this->assertSession()->pageTextNotContains('This site accepts application passwords for');
    $this->assertSession()->pageTextContains('A client can check which password it is using at');
  }

  /**
   * A revoked or expired password fails on the next request, cache or not.
   */
  public function testRevocationIsImmediate(): void {
    $new = $this->createPassword();
    $path = '/application-passwords-test/cached';
    $this->assertSame(200, $this->request('GET', $path, $this->basic($new))->getStatusCode());
    $this->assertSame('HIT', $this->request('GET', $path, $this->basic($new))->getHeaderLine('X-Drupal-Dynamic-Cache'));

    $this->manager()->revoke($new->applicationPassword, 'owner');
    $this->assertSame(401, $this->request('GET', $path, $this->basic($new))->getStatusCode());

    // Expiry: one that expires in two seconds.
    $expiring = $this->createPassword('Expiring', ['expires' => \Drupal::time()->getCurrentTime() + 2]);
    $this->assertSame(200, $this->request('GET', $path, $this->basic($expiring))->getStatusCode());
    $expiry = (int) $expiring->applicationPassword->getExpiry();
    $this->assertSame(gmdate('D, d M Y H:i:s \G\M\T', $expiry), $this->request('GET', $path, $this->basic($expiring))->getHeaderLine('Application-Password-Expires'));
    // Wait on the clock itself, not a fixed delay.
    while (time() < $expiry) {
      usleep(100000);
    }
    $response = $this->request('GET', $path, $this->bearer($expiring));
    $this->assertSame(401, $response->getStatusCode());
    $this->assertStringContainsString('error_description="The application password has expired"', $response->getHeaderLine('WWW-Authenticate'));
  }

  /**
   * Clients can inspect and revoke the password they use.
   */
  public function testIntrospection(): void {
    $new = $this->createPassword('Acme CI', ['route_groups' => ['jsonapi'], 'permissions' => ['access site reports']]);
    $response = $this->request('GET', '/application-passwords/introspect', $this->bearer($new));
    $this->assertSame(200, $response->getStatusCode());
    $this->assertStringContainsString('no-store', $response->getHeaderLine('Cache-Control'));
    $body = $this->json($response);
    $this->assertSame('Acme CI', $body['name']);
    $this->assertSame($new->applicationPassword->getDisplayIdentifier(), $body['identifier']);
    $this->assertSame(['id' => (int) $this->owner->id(), 'name' => 'acme-bot'], $body['user']);
    $this->assertSame(['jsonapi'], $body['route_groups']);
    $this->assertSame(['access site reports'], $body['permissions']);
    $this->assertNull($body['allowed_ips']);
    $this->assertSame('bearer', $body['scheme']);
    $this->assertStringNotContainsString(substr($new->getPassword(), 16), (string) $response->getBody());

    $this->assertSame(204, $this->request('DELETE', '/application-passwords/introspect', $this->bearer($new))->getStatusCode());
    $this->assertSame(401, $this->request('GET', '/application-passwords/introspect', $this->bearer($new))->getStatusCode());
    $this->assertSame(0, $this->manager()->countForUser((int) $this->owner->id()));
  }

  /**
   * Creates a password for the owner.
   *
   * @param string $label
   *   The name.
   * @param array<string, mixed> $options
   *   Manager options.
   */
  protected function createPassword(string $label = 'Acme sync', array $options = []): NewApplicationPassword {
    return $this->manager()->create($this->reloadOwner(), $label, $options);
  }

  /**
   * Returns Guzzle options for HTTP Basic with a password.
   *
   * @return array<string, mixed>
   *   Request options.
   */
  protected function basic(NewApplicationPassword $new): array {
    return [RequestOptions::AUTH => ['acme-bot', $new->getPassword()]];
  }

  /**
   * Returns Guzzle options for a bearer token.
   *
   * @return array<string, mixed>
   *   Request options.
   */
  protected function bearer(NewApplicationPassword $new): array {
    return [RequestOptions::HEADERS => ['Authorization' => 'Bearer ' . $new->getPassword()]];
  }

  /**
   * Sends a request to the test site without following redirects.
   *
   * @param string $method
   *   The HTTP method.
   * @param string $path
   *   The path.
   * @param array<string, mixed> $options
   *   Guzzle options.
   */
  protected function request(string $method, string $path, array $options = []): ResponseInterface {
    $options += [RequestOptions::HTTP_ERRORS => FALSE, RequestOptions::ALLOW_REDIRECTS => FALSE];
    if (str_starts_with($path, '/jsonapi')) {
      $options[RequestOptions::HEADERS] = ($options[RequestOptions::HEADERS] ?? []) + ['Accept' => 'application/vnd.api+json'];
    }
    return $this->getHttpClient()->request($method, Url::fromUserInput($path)->setAbsolute()->toString(), $options);
  }

  /**
   * Decodes a JSON response body.
   *
   * @return array<string, mixed>
   *   The decoded body.
   */
  protected function json(ResponseInterface $response): array {
    $data = json_decode((string) $response->getBody(), TRUE);
    $this->assertIsArray($data, (string) $response->getBody());
    return $data;
  }

  /**
   * Returns a fresh copy of the owner.
   */
  protected function reloadOwner(): UserInterface {
    $owner = \Drupal::entityTypeManager()->getStorage('user')->loadUnchanged((int) $this->owner->id());
    $this->assertInstanceOf(UserInterface::class, $owner);
    return $owner;
  }

  /**
   * Returns the manager service.
   */
  protected function manager(): ApplicationPasswordManagerInterface {
    return \Drupal::service(ApplicationPasswordManagerInterface::class);
  }

}
