<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Functional;

use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\EventSubscriber\ErrorPageSubscriber;
use Drupal\application_passwords\NewApplicationPassword;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Database\Statement\FetchAs;
use Drupal\Core\Url;
use Drupal\Tests\BrowserTestBase;
use Drupal\user\UserInterface;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Psr\Http\Message\ResponseInterface;

/**
 * Tests what a password gets back from pages that do not take it.
 *
 * A route that refuses application passwords answers 403, and a path that
 * does not exist answers 404, but by then the request has been authenticated.
 * The error page must not be built for the owner: its menus and blocks are
 * site UI, which a password is never a way into.
 */
#[CoversClass(ErrorPageSubscriber::class)]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class ErrorPageTest extends BrowserTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'application_passwords',
    'application_passwords_test',
    'block',
    'dblog',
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
    $this->owner = $this->drupalCreateUser(['use application passwords', 'access site reports'], 'acme-bot');
    $this->config('application_passwords.settings')
      ->set('allow_insecure', TRUE)
      ->set('route_groups.acme', [
        'label' => 'Acme',
        'routes' => ['application_passwords_test.grouped'],
        'accept' => 'always',
      ])
      ->save();
    // Shows "My account" and "Log out" to a signed-in user, "Log in" to
    // everyone else: it tells who an error page was built for.
    $this->drupalPlaceBlock('system_menu_block:account');
  }

  /**
   * Error pages on routes that refuse a password are not the owner's.
   */
  public function testErrorPagesAreNotBuiltForTheOwner(): void {
    $any = $this->createPassword('Any');
    $acme_only = $this->createPassword('Acme only', ['route_groups' => ['acme']]);
    $uid = $this->owner->id();

    // The block does tell the two apart: the owner's own session sees it.
    $this->drupalLogin($this->owner);
    $this->drupalGet('/no-such-acme-page');
    $this->assertSession()->statusCodeEquals(404);
    $this->assertSession()->linkExists('Log out');
    $this->drupalLogout();

    $refused = [
      // An ordinary page, an account page and an admin page.
      '/application-passwords-test/html' => 403,
      "/user/$uid/edit" => 403,
      '/admin/people/application-passwords' => 403,
      // No route at all.
      '/no-such-acme-page' => 404,
    ];
    foreach ($refused as $path => $status) {
      $this->assertBuiltForAnonymous($this->request($path, $any), $status, $path);
    }
    // A route that takes passwords, but not one limited to another group.
    $this->assertBuiltForAnonymous($this->request('/application-passwords-test/whoami', $acme_only), 403, 'Outside its route group.');
    $this->assertBuiltForAnonymous($this->request('/no-such-acme-page', $acme_only), 404, 'No route, limited password.');

    // Where the password is accepted the request is still the owner's.
    $response = $this->request('/application-passwords-test/whoami', $any);
    $this->assertSame(200, $response->getStatusCode());
    $this->assertSame((int) $uid, json_decode((string) $response->getBody(), TRUE)['uid']);
    $this->assertSame(200, $this->request('/application-passwords-test/grouped', $acme_only)->getStatusCode());
  }

  /**
   * Refused requests are in the site log once, by core, with no secret.
   *
   * This module logs nothing for a made-up password or a wrong secret, but
   * core logs every "401" and "403" it answers, whatever caused it. The
   * README says so; this keeps it honest, and checks what such an entry
   * holds.
   */
  public function testCoreLogsRefusalsWithoutTheSecret(): void {
    $new = $this->createPassword('Any');
    $token = $new->getPassword();
    $wrong = substr($token, 0, 4 + Token::SELECTOR_LENGTH) . str_repeat('x', Token::SECRET_LENGTH);
    $wrong .= Token::checksum($wrong);
    $made_up = Token::generate()->toString();
    $database = \Drupal::database();
    $database->truncate('watchdog')->execute();

    foreach ([$wrong, $made_up] as $password) {
      $response = $this->getHttpClient()->request('GET', $this->absolute('/application-passwords-test/whoami'), [
        RequestOptions::AUTH => ['acme-bot', $password],
        RequestOptions::HTTP_ERRORS => FALSE,
      ]);
      $this->assertSame(401, $response->getStatusCode());
    }

    $rows = $database->select('watchdog', 'w')->fields('w')->execute()?->fetchAll(FetchAs::Associative) ?? [];
    $types = array_map(static fn (array $row): string => (string) $row['type'], $rows);
    $this->assertSame(['client error', 'client error'], $types, 'Core logs each refusal; this module adds nothing.');
    foreach ($rows as $row) {
      $entry = serialize($row);
      foreach ([$token, $wrong, $made_up] as $password) {
        $this->assertStringNotContainsString(substr($password, 4 + Token::SELECTOR_LENGTH, Token::SECRET_LENGTH), $entry);
        $this->assertStringNotContainsString(substr($password, 4, Token::SELECTOR_LENGTH), $entry, 'Not even the identifier.');
      }
      $this->assertStringNotContainsString('acme-bot', $entry);
    }
  }

  /**
   * Asserts an error page was built for an anonymous visitor.
   */
  protected function assertBuiltForAnonymous(ResponseInterface $response, int $status, string $message): void {
    $body = (string) $response->getBody();
    $this->assertSame($status, $response->getStatusCode(), $message);
    $this->assertStringContainsString('Log in', $body, "$message The account menu is on the page.");
    $this->assertStringNotContainsString('Log out', $body, $message);
    $this->assertStringNotContainsString('My account', $body, $message);
    $this->assertStringNotContainsString('acme-bot', $body, $message);
    $this->assertSame([], $response->getHeader('Set-Cookie'), "$message No session is started.");
    $this->assertStringContainsString('private', $response->getHeaderLine('Cache-Control'), $message);
  }

  /**
   * Requests a path with a password, without following redirects.
   */
  protected function request(string $path, NewApplicationPassword $password): ResponseInterface {
    return $this->getHttpClient()->request('GET', $this->absolute($path), [
      RequestOptions::AUTH => ['acme-bot', $password->getPassword()],
      RequestOptions::HTTP_ERRORS => FALSE,
      RequestOptions::ALLOW_REDIRECTS => FALSE,
    ]);
  }

  /**
   * Returns the absolute URL of a path on the test site.
   */
  protected function absolute(string $path): string {
    return Url::fromUserInput($path)->setAbsolute()->toString();
  }

  /**
   * Creates a password for the owner.
   *
   * @param string $label
   *   The name.
   * @param array<string, mixed> $options
   *   Manager options.
   */
  protected function createPassword(string $label, array $options = []): NewApplicationPassword {
    return \Drupal::service(ApplicationPasswordManagerInterface::class)->create($this->owner, $label, $options);
  }

}
