<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Unit;

use Drupal\application_passwords\IpRange;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;

/**
 * Tests IP address and CIDR range handling.
 */
#[CoversClass(IpRange::class)]
#[Group('application_passwords')]
final class IpRangeTest extends UnitTestCase {

  /**
   * Validates addresses and ranges.
   */
  #[DataProvider('providerValidity')]
  public function testIsValid(string $value, bool $expected): void {
    $this->assertSame($expected, IpRange::isValid($value));
  }

  /**
   * Validity cases.
   *
   * @return array<string, array{string, bool}>
   *   Test cases.
   */
  public static function providerValidity(): array {
    return [
      'ipv4' => ['203.0.113.7', TRUE],
      'ipv4 cidr' => ['203.0.113.0/24', TRUE],
      'ipv4 /0' => ['0.0.0.0/0', TRUE],
      'ipv4 /32' => ['203.0.113.7/32', TRUE],
      'ipv4 /33' => ['203.0.113.0/33', FALSE],
      'ipv6' => ['2001:db8::1', TRUE],
      'ipv6 cidr' => ['2001:db8::/32', TRUE],
      'ipv6 /129' => ['2001:db8::/129', FALSE],
      'host name' => ['example.test', FALSE],
      'negative mask' => ['203.0.113.0/-1', FALSE],
      'empty mask' => ['203.0.113.0/', FALSE],
      'out of range octet' => ['203.0.113.256', FALSE],
      'empty' => ['', FALSE],
    ];
  }

  /**
   * Matches client addresses against ranges.
   */
  public function testMatches(): void {
    $ranges = ['203.0.113.0/24', '2001:db8::/32'];
    $this->assertTrue(IpRange::matches('203.0.113.250', $ranges));
    $this->assertTrue(IpRange::matches('2001:db8:1::5', $ranges));
    $this->assertFalse(IpRange::matches('198.51.100.1', $ranges));
    $this->assertFalse(IpRange::matches(NULL, $ranges));
    $this->assertFalse(IpRange::matches('', $ranges));
    $this->assertTrue(IpRange::matches('192.0.2.1', ['192.0.2.1']));
  }

  /**
   * Splits free text on whitespace and commas, dropping duplicates.
   */
  public function testSplit(): void {
    $this->assertSame(['203.0.113.7', '2001:db8::/32', '192.0.2.1'], IpRange::split("203.0.113.7\n 2001:db8::/32, 192.0.2.1,203.0.113.7\r\n"));
    $this->assertSame([], IpRange::split(" \n "));
  }

}
