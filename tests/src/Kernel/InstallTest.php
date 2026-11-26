<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\application_passwords\Token\Token;
use Drupal\Tests\SchemaCheckTestTrait;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the configuration schema, its validation, and uninstalling.
 */
#[CoversNothing]
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class InstallTest extends ApplicationPasswordsKernelTestBase {

  use SchemaCheckTestTrait;

  /**
   * The shipped configuration matches its schema and is fully valid.
   */
  public function testDefaultConfigIsValid(): void {
    $this->assertConfigSchemaByName('application_passwords.settings');
    $typed = $this->container->get('config.typed')->get('application_passwords.settings');
    $messages = [];
    foreach ($typed->validate() as $violation) {
      $messages[] = $violation->getPropertyPath() . ': ' . $violation->getMessage();
    }
    $this->assertSame([], $messages);
  }

  /**
   * Invalid settings are rejected by the schema's constraints.
   */
  public function testInvalidConfigIsRejected(): void {
    $typed_config = $this->container->get('config.typed');
    $data = $this->config('application_passwords.settings')->getRawData();
    $cases = [
      'flood limit of zero' => ['flood', ['limit' => 0, 'window' => 3600]],
      'tiny flood window' => ['flood', ['limit' => 5, 'window' => 10]],
      'flood setting from an older build' => ['flood', ['limit' => 5, 'junk_limit' => 100, 'window' => 3600]],
      'too many per user' => ['max_per_user', 5000],
      'negative lifetime' => ['max_lifetime', -1],
      'interval over a day' => ['last_used_interval', 90000],
      'bad group key' => ['route_groups', ['Bad Key' => $this->group('X', ['x.*'])]],
      'group without routes' => ['route_groups', ['empty' => $this->group('Empty', [])]],
      'bad route pattern' => ['route_groups', ['odd' => $this->group('Odd', ['a b'])]],
      'group without label' => ['route_groups', ['nolabel' => $this->group('', ['x.*'])]],
      'unknown accept mode' => ['route_groups', ['odd' => $this->group('Odd', ['x.*'], 'sometimes')]],
    ];
    foreach ($cases as $case => [$key, $value]) {
      $invalid = [$key => $value] + $data;
      $violations = $typed_config->createFromNameAndData('application_passwords.settings', $invalid)->validate();
      $this->assertGreaterThan(0, $violations->count(), $case);
    }
  }

  /**
   * Builds a route group configuration value.
   *
   * @param string $label
   *   The label.
   * @param string[] $routes
   *   The route name patterns.
   * @param string $accept
   *   Where the group accepts passwords.
   *
   * @return array{label: string, routes: string[], accept: string}
   *   The route group.
   */
  protected function group(string $label, array $routes, string $accept = 'listed'): array {
    return ['label' => $label, 'routes' => $routes, 'accept' => $accept];
  }

  /**
   * Uninstalling removes the tables, the configuration and flood entries.
   */
  public function testUninstall(): void {
    $owner = $this->createOwner([], 'acme-dev');
    $created = $this->createPassword($owner);
    $token = $created->getPassword();
    $warning = 'pw-' . $created->applicationPassword->id();
    // One unknown password and one wrong secret from this address, and the
    // real one over plain HTTP, which is logged once and then throttled.
    $this->authenticate($this->apiRequest(Token::generate()->toString(), 'acme-dev'));
    $wrong = substr($token, 0, 16) . str_repeat('W', 32);
    $this->authenticate($this->apiRequest($wrong . Token::checksum($wrong), 'acme-dev'));
    $this->authenticate($this->apiRequest($token, 'acme-dev', FALSE));
    // Kernel tests use the memory flood backend; keep the instance the
    // uninstall hook clears, as the container is rebuilt afterwards.
    $flood = $this->container->get('flood');
    $this->assertFalse($flood->isAllowed(ApplicationPasswordAuth::FLOOD_EVENT, 2, 3600, 'ip-203.0.113.10'));
    $this->assertFalse($flood->isAllowed(ApplicationPasswordAuth::INSECURE_WARNING_EVENT, 1, ApplicationPasswordAuth::INSECURE_WARNING_INTERVAL, $warning));

    // Core refuses to uninstall while content exists, as for any entity type.
    $storage = $this->container->get('entity_type.manager')->getStorage('application_password');
    $storage->delete($storage->loadMultiple());
    $this->container->get('module_installer')->uninstall(['application_passwords']);

    $schema = $this->container->get('database')->schema();
    $tables = [
      'application_password',
      'application_password__route_groups',
      'application_password__permissions',
      'application_password__roles',
      'application_password__allowed_ips',
    ];
    foreach ($tables as $table) {
      $this->assertFalse($schema->tableExists($table), $table);
    }
    $this->assertTrue($this->container->get('config.factory')->get('application_passwords.settings')->isNew());
    $this->assertTrue($flood->isAllowed(ApplicationPasswordAuth::FLOOD_EVENT, 1, 3600, 'ip-203.0.113.10'), 'Failures cleared.');
    $this->assertTrue($flood->isAllowed(ApplicationPasswordAuth::INSECURE_WARNING_EVENT, 1, ApplicationPasswordAuth::INSECURE_WARNING_INTERVAL, $warning), 'Warning throttle cleared.');
  }

}
