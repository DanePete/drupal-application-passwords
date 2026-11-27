<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Benchmark;

use Drupal\application_passwords\Authentication\Provider\ApplicationPasswordAuth;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Password\PhpPassword;
use Drupal\Tests\application_passwords\Kernel\ApplicationPasswordsKernelTestBase;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * Measures what authentication costs; run by hand, never in CI.
 *
 * Not named *Test.php, so no test suite discovers it. Run it with a real
 * database for realistic numbers:
 *
 * @code
 * SIMPLETEST_DB=mysql://root:root@db/simpletest scripts/module-test.sh \
 *   web/modules/contrib/application_passwords/tests/src/Benchmark/AuthenticationBenchmark.php kernel
 * @endcode
 *
 * The table is written to application_passwords_benchmark.txt in the system
 * temporary directory (inside the web container), not printed, so PHPUnit
 * does not flag the run as risky.
 */
#[Group('application_passwords_benchmark')]
#[RunTestsInSeparateProcesses]
final class AuthenticationBenchmark extends ApplicationPasswordsKernelTestBase {

  /**
   * {@inheritdoc}
   *
   * With dblog, so log writes are real database inserts.
   */
  protected static $modules = ['system', 'user', 'dblog', 'application_passwords'];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installSchema('dblog', ['watchdog']);
  }

  /**
   * Iterations per measurement.
   */
  protected const ITERATIONS = 2000;

  /**
   * Measures authentication at small and large table sizes.
   */
  public function testBenchmark(): void {
    $results = [];
    $owner = $this->createOwner(['access content', 'access site reports'], 'acme-bench');
    $token = $this->createPassword($owner)->getPassword();
    $limited = $this->createPassword($owner, ['permissions' => ['access content']], 'Limited')->getPassword();
    $provider = $this->container->get('application_passwords.authentication');

    // No Authorization header: the cost every page view pays. Building the
    // request is measured alone so it can be subtracted.
    $results['baseline: Request::create() alone'] = $this->time(static fn () => Request::create('https://example.test/'), 20000);
    $results['applies() incl. Request::create(), no credentials'] = $this->time(static fn () => $provider->applies(Request::create('https://example.test/')), 20000);

    $results['Token::parse() + hash compare'] = $this->time(static fn () => Token::parse($token)?->matches('sha256:x'), 20000);

    $results['authenticate(), warm caches, 2 passwords in table'] = $this->time(fn () => $this->authenticate($this->apiRequest($token, 'acme-bench')));

    // Scale: 100,000 more passwords across 10,000 accounts.
    $this->bulkInsert(100000, (int) $owner->id());
    $count = (int) $this->container->get('database')->select('application_password')->countQuery()->execute()?->fetchField();
    $results["authenticate(), warm caches, $count passwords"] = $this->time(fn () => $this->authenticate($this->apiRequest($token, 'acme-bench')));

    $storage = $this->container->get('entity_type.manager')->getStorage('application_password');
    $results["authenticate(), cold entity cache, $count passwords"] = $this->time(function () use ($storage, $token): void {
      $storage->resetCache();
      $this->container->get('cache.entity')->deleteAll();
      $this->authenticate($this->apiRequest($token, 'acme-bench'));
    }, 500);

    // A wrong secret for a real identifier must cost what a made-up one
    // does, or the timing tells which identifiers exist. Fresh addresses keep
    // the flood limit out of the way; the order alternates to share any drift.
    $wrong = substr($token, 0, 4 + Token::SELECTOR_LENGTH) . str_repeat('Z', Token::SECRET_LENGTH);
    $wrong .= Token::checksum($wrong);
    $address = static fn (): string => '198.51.' . random_int(0, 255) . '.' . random_int(1, 254);
    foreach ([1, 2] as $round) {
      $made_up = fn () => $this->authenticate($this->apiRequest(Token::generate()->toString(), 'acme-bench', TRUE, $address()));
      $live = fn () => $this->authenticate($this->apiRequest($wrong, 'acme-bench', TRUE, $address()));
      $results["refusal (unknown selector), $count passwords, round $round"] = $this->time($made_up, 1000);
      $results["refusal (wrong secret, live selector), round $round"] = $this->time($live, 1000);
    }
    $logger = $this->container->get('logger.channel.application_passwords');
    $context = ['@id' => 1, '@reason' => 'wrong_secret'];
    $notice = static fn () => $logger->notice('Application password @id refused: @reason.', $context);
    $results['for comparison: one dblog notice (no longer written)'] = $this->time($notice, 1000);

    // Permission checks under a limited password versus an unlimited one.
    $this->authenticate($this->apiRequest($token, 'acme-bench'));
    $results['hasPermission(), unlimited password'] = $this->time(static fn () => $owner->hasPermission('access site reports'), 5000);
    $this->authenticate($this->apiRequest($limited, 'acme-bench'));
    $results['hasPermission(), permission-limited password'] = $this->time(static fn () => $owner->hasPermission('access site reports'), 5000);

    // A password made for the owner by another account: the creator's
    // current permissions are calculated on every authentication. Within one
    // request they come from the static cache; a new request reads them from
    // the persistent cache, which clearing the static one simulates.
    // Created outside the limited request above, which would limit the owner.
    $this->makeMainRequest(Request::create('https://example.test/'));
    $creator = $this->createOwner([
      'access content',
      'access site reports',
      ApplicationPasswordAuth::CREATE_FOR_OTHERS_PERMISSION,
    ], 'acme-bench-support');
    $options = ['permissions' => ['access site reports'], 'notify' => FALSE];
    $for_other = $this->manager->create($owner, 'Made by support', $options, $creator)->getPassword();
    $static = $this->container->get('cache.access_policy_memory');
    $results['authenticate(), own password, static caches cleared'] = $this->time(function () use ($static, $token): void {
      $static->deleteAll();
      $this->authenticate($this->apiRequest($token, 'acme-bench'));
    });
    $results['authenticate(), made by another account, same'] = $this->time(function () use ($static, $for_other): void {
      $static->deleteAll();
      $this->authenticate($this->apiRequest($for_other, 'acme-bench'));
    });
    $this->authenticate($this->apiRequest($for_other, 'acme-bench'));
    $results['hasPermission(), made by another account'] = $this->time(static fn () => $owner->hasPermission('access site reports'), 5000);

    // What basic_auth pays per request at PHP's default bcrypt cost.
    $bcrypt = new PhpPassword();
    $hash = $bcrypt->hash('an ordinary account passphrase');
    $results['basic_auth bcrypt check, PHP default cost'] = $this->time(static fn () => $bcrypt->check('an ordinary account passphrase', $hash), 10);

    $heading = 'Measurement (PHP ' . PHP_VERSION . ', ' . $this->container->get('database')->driver() . ')';
    $lines = ["\n", sprintf("%-58s %12s\n", $heading, 'per call')];
    foreach ($results as $label => $microseconds) {
      $lines[] = sprintf("%-58s %9.1f µs\n", $label, $microseconds);
    }
    $file = sys_get_temp_dir() . '/application_passwords_benchmark.txt';
    $this->assertNotFalse(file_put_contents($file, implode('', $lines)));
  }

  /**
   * Returns the mean wall time of a callable, in microseconds.
   */
  protected function time(callable $callable, int $iterations = self::ITERATIONS): float {
    // Warm up.
    for ($i = 0; $i < 10; $i++) {
      $callable();
    }
    $start = hrtime(TRUE);
    for ($i = 0; $i < $iterations; $i++) {
      $callable();
    }
    return (hrtime(TRUE) - $start) / $iterations / 1000;
  }

  /**
   * Inserts passwords straight into the table, in batches.
   */
  protected function bulkInsert(int $count, int $first_uid): void {
    $database = $this->container->get('database');
    $now = $this->container->get('datetime.time')->getCurrentTime();
    for ($done = 0; $done < $count; $done += 1000) {
      $insert = $database->insert('application_password')->fields([
        'uuid',
        'uid',
        'label',
        'selector',
        'secret_hash',
        'created',
      ]);
      for ($i = 0; $i < 1000; $i++) {
        $token = Token::generate();
        $insert->values([
          $this->container->get('uuid')->generate(),
          $first_uid + 1 + (($done + $i) % 10000),
          'Northwind ' . ($done + $i),
          $token->selector,
          $token->hash(),
          $now,
        ]);
      }
      $insert->execute();
    }
  }

}
