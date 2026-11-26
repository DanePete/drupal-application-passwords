<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\application_passwords\NewApplicationPassword;
use Drupal\Core\DependencyInjection\ContainerBuilder;
use Drupal\Core\Session\AccountInterface;
use Drupal\KernelTests\KernelTestBase;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\user\UserInterface;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;

/**
 * Shared setup for the kernel tests.
 */
abstract class ApplicationPasswordsKernelTestBase extends KernelTestBase {

  use UserCreationTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'application_passwords'];

  /**
   * The application password manager.
   */
  protected ApplicationPasswordManagerInterface $manager;

  /**
   * {@inheritdoc}
   */
  public function register(ContainerBuilder $container): void {
    parent::register($container);
    $container->getDefinition('datetime.time')->setClass(AdjustableTime::class);
    // Outermost spy on the password service, around this module's decorator.
    $container->register('application_passwords_test.password_spy', CountingPassword::class)
      ->setDecoratedService('password', NULL, -10)
      ->addArgument(new Reference('application_passwords_test.password_spy.inner'));
  }

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    AdjustableTime::$offset = 0;
    CountingPassword::$calls = ['hash' => 0, 'check' => 0, 'needsRehash' => 0];
    $this->installEntitySchema('user');
    $this->installEntitySchema('application_password');
    $this->installSchema('user', ['users_data']);
    $this->installConfig(['system', 'user', 'application_passwords']);
    $this->config('system.site')->set('name', 'Acme "Widgets"')->save();
    // Take uid 1, the super user, so test accounts are ordinary.
    $this->createUser([], 'acme-root');
    $this->manager = $this->container->get(ApplicationPasswordManagerInterface::class);
  }

  /**
   * Creates an account that may use application passwords.
   *
   * @param string[] $permissions
   *   Further permissions.
   * @param string|null $name
   *   The account name.
   */
  protected function createOwner(array $permissions = [], ?string $name = NULL): UserInterface {
    $user = $this->createUser(array_merge(['use application passwords'], $permissions), $name);
    $user->setEmail(($name ?? $user->getAccountName()) . '@example.test')->save();
    return $user;
  }

  /**
   * Creates an application password.
   *
   * @param \Drupal\user\UserInterface $owner
   *   The owner.
   * @param array<string, mixed> $options
   *   Manager options.
   * @param string $label
   *   The name.
   */
  protected function createPassword(UserInterface $owner, array $options = [], string $label = 'Acme sync'): NewApplicationPassword {
    return $this->manager->create($owner, $label, $options);
  }

  /**
   * Builds an API request carrying a password.
   *
   * @param string $password
   *   The password.
   * @param string|null $username
   *   The HTTP Basic user name, or NULL to send a bearer token.
   * @param bool $https
   *   Whether the request is over HTTPS.
   * @param string $ip
   *   The client address.
   */
  protected function apiRequest(string $password, ?string $username, bool $https = TRUE, string $ip = '203.0.113.10'): Request {
    $server = ['REMOTE_ADDR' => $ip];
    if ($username === NULL) {
      $server['HTTP_AUTHORIZATION'] = 'Bearer ' . $password;
    }
    else {
      $server['PHP_AUTH_USER'] = $username;
      $server['PHP_AUTH_PW'] = $password;
    }
    return Request::create(($https ? 'https' : 'http') . '://example.test/api', 'GET', [], [], [], $server);
  }

  /**
   * Makes a request the main request and authenticates it.
   *
   * Mirrors AuthenticationSubscriber: the current user is set only when the
   * provider returns an account.
   */
  protected function authenticate(Request $request): ?AccountInterface {
    $this->makeMainRequest($request);
    $provider = $this->container->get('application_passwords.authentication');
    $account = $provider->applies($request) ? $provider->authenticate($request) : NULL;
    if ($account) {
      $this->container->get('current_user')->setAccount($account);
    }
    return $account;
  }

  /**
   * Replaces the request stack's contents with one main request.
   */
  protected function makeMainRequest(Request $request): void {
    if (!$request->hasSession()) {
      $request->setSession(new Session(new MockArraySessionStorage()));
    }
    $stack = $this->container->get('request_stack');
    while ($stack->pop()) {
      // Empty the stack.
    }
    $stack->push($request);
  }

  /**
   * Returns the refusal a request ended with, if any.
   */
  protected function getRefusal(Request $request): ?\Throwable {
    $exception = $request->attributes->get(ApplicationPasswordAuth::FAILURE_ATTRIBUTE);
    return $exception instanceof \Throwable ? $exception : NULL;
  }

}
