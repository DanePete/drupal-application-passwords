<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Functional;

use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\Core\Url;
use Drupal\rest\Entity\RestResourceConfig;
use Drupal\rest\RestResourceConfigInterface;
use Drupal\Tests\BrowserTestBase;
use Drupal\user\UserInterface;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests application passwords on core REST resources.
 *
 * REST resources say which authentication providers they accept; the REST
 * route group follows that ("listed"), so this tests each combination.
 */
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class RestTest extends BrowserTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['application_passwords', 'rest', 'serialization', 'basic_auth'];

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
    $this->owner = $this->drupalCreateUser(['use application passwords', 'access user profiles'], 'acme-rest');
    $this->config('application_passwords.settings')->set('allow_insecure', TRUE)->save();
  }

  /**
   * Each REST authentication setting, and the route group limits.
   */
  public function testRestResource(): void {
    $manager = \Drupal::service(ApplicationPasswordManagerInterface::class);
    $any = $manager->create($this->owner, 'Any')->getPassword();
    $rest_only = $manager->create($this->owner, 'REST only', ['route_groups' => ['rest']])->getPassword();
    $jsonapi_only = $manager->create($this->owner, 'JSON:API only', ['route_groups' => ['jsonapi']])->getPassword();
    $get = fn (string $password): int => $this->getHttpClient()->request('GET', Url::fromRoute('entity.user.canonical', ['user' => $this->owner->id()], [
      'absolute' => TRUE,
      'query' => ['_format' => 'json'],
    ])->toString(), [
      RequestOptions::AUTH => ['acme-rest', $password],
      RequestOptions::HTTP_ERRORS => FALSE,
    ])->getStatusCode();

    // A resource that accepts HTTP Basic accepts application passwords...
    $this->setAuthentication(['basic_auth']);
    $this->assertSame(200, $get($any));
    $this->assertSame(200, $get($rest_only));
    $this->assertSame(403, $get($jsonapi_only), 'A password limited to JSON:API is refused on REST.');
    // ... unless the site turns that off.
    $this->config('application_passwords.settings')->set('accept_basic_auth_routes', FALSE)->save();
    $this->assertSame(403, $get($any));

    // A resource that lists application passwords accepts them either way.
    $this->setAuthentication(['application_passwords']);
    $this->assertSame(200, $get($any));

    // A resource limited to sessions refuses them.
    $this->setAuthentication(['cookie']);
    $this->assertSame(403, $get($any));

    // "Never" on the REST group refuses them even where listed.
    $this->setAuthentication(['application_passwords']);
    $this->config('application_passwords.settings')->set('route_groups.rest.accept', 'never')->save();
    $this->assertSame(403, $get($any));
  }

  /**
   * Sets the authentication providers of the user resource.
   *
   * @param string[] $providers
   *   Provider IDs.
   */
  protected function setAuthentication(array $providers): void {
    $config = RestResourceConfig::load('entity.user') ?? RestResourceConfig::create([
      'id' => 'entity.user',
      'plugin_id' => 'entity:user',
      'granularity' => RestResourceConfigInterface::RESOURCE_GRANULARITY,
    ]);
    $config->set('configuration', [
      'methods' => ['GET'],
      'formats' => ['json'],
      'authentication' => $providers,
    ])->save();
    // As core's REST tests do: reset this process's record of invalidated
    // cache tags, or the second rebuild would not invalidate the routes the
    // site cached after the first.
    $this->refreshVariables();
    \Drupal::service('router.builder')->rebuild();
  }

}
