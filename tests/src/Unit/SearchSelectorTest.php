<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Unit;

use Drupal\application_passwords\ApplicationPasswordListBuilder;
use Drupal\application_passwords\Token\Token;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;

/**
 * Tests finding a password's selector in whatever text was leaked.
 */
#[CoversClass(Token::class)]
#[CoversClass(ApplicationPasswordListBuilder::class)]
#[Group('application_passwords')]
final class SearchSelectorTest extends UnitTestCase {

  /**
   * A fixed token, so data providers can build shapes around it.
   */
  protected const TOKEN = 'dap_3fJ9kQ2mXc8L77777777777777777777777777777777000000';

  /**
   * Returns a valid token string and its selector.
   *
   * @return array{string, string}
   *   The token and its selector.
   */
  protected static function token(): array {
    $payload = substr(self::TOKEN, 0, 48);
    return [$payload . Token::checksum($payload), '3fJ9kQ2mXc8L'];
  }

  /**
   * Every paste shape from the review finds the selector, not a bogus one.
   */
  #[DataProvider('providerShapes')]
  public function testFindsSelector(string $shape): void {
    [$token, $selector] = self::token();
    $text = str_replace('TOKEN', $token, $shape);
    $this->assertSame($selector, Token::findSelector($text));
    $this->assertSame($selector, ApplicationPasswordListBuilder::selectorFromSearch($text));
    $this->assertTrue(Token::mayContainSecret($text));
  }

  /**
   * The shapes a leaked password turns up in.
   *
   * @return array<string, array{string}>
   *   Templates where TOKEN stands for the password.
   */
  public static function providerShapes(): array {
    return [
      'bare' => ['TOKEN'],
      'double quoted' => ['"TOKEN"'],
      'single quoted' => ["'TOKEN'"],
      '.env line' => ['APP_PASSWORD=TOKEN'],
      'Bearer value' => ['Bearer TOKEN'],
      'Authorization header' => ['Authorization: Bearer TOKEN'],
      'user:password' => ['acme-bot:TOKEN'],
      'JSON' => ['{"token":"TOKEN"}'],
      'JSON with escapes' => ['{"token":"dap_' . substr(self::token()[0], 4) . '"}'],
      'URL userinfo' => ['https://acme-bot:TOKEN@example.test/'],
      'URL-encoded' => ['https://example.test/?key=' . rawurlencode('acme:TOKEN')],
      'log line' => ['2026-11-26 10:00:00 POST /jsonapi Authorization=TOKEN status=401'],
      'trailing newline' => ["TOKEN\n"],
      'identifier' => ['dap_3fJ9kQ2mXc8L…'],
      'identifier with dots' => ['dap_3fJ9kQ2mXc8L...'],
      'truncated password' => ['dap_3fJ9kQ2mXc8L7777777777'],
    ];
  }

  /**
   * HTTP Basic credentials are base64-decoded.
   */
  public function testBasicHeader(): void {
    [$token, $selector] = self::token();
    $header = 'Authorization: Basic ' . base64_encode('acme-bot:' . $token);
    $this->assertSame($selector, Token::findSelector($header));
    $this->assertTrue(Token::mayContainSecret($header));
  }

  /**
   * A whole, valid password wins over a stray identifier earlier on.
   */
  public function testWholePasswordWins(): void {
    $other = Token::generate();
    $text = 'see dap_ZZZZZZZZZZZZ and then ' . $other->toString();
    $this->assertSame($other->selector, Token::findSelector($text));
  }

  /**
   * User names are not secrets; secrets without a selector are flagged.
   */
  public function testClassification(): void {
    $this->assertNull(Token::findSelector('acme-bot'));
    $this->assertFalse(Token::mayContainSecret('acme-bot'));
    $this->assertFalse(Token::mayContainSecret('northwind sync user'));
    $this->assertNull(Token::findSelector('Authorization: Bearer eyJhbGciOiJSUzI1NiJ9abcdefghijklmnopqrstuvwxyz0123'));
    $this->assertTrue(Token::mayContainSecret('Authorization: Bearer eyJhbGciOiJSUzI1NiJ9abcdefghijklmnopqrstuvwxyz0123'), 'A long secret of another kind.');
    $this->assertTrue(Token::mayContainSecret('dap_short'), 'Anything with the prefix.');
    $this->assertNull(Token::findSelector('dap_short'));
    // A bare selector is accepted only by the list builder's helper.
    $this->assertNull(Token::findSelector('3fJ9kQ2mXc8L'));
    $this->assertSame('3fJ9kQ2mXc8L', ApplicationPasswordListBuilder::selectorFromSearch('3fJ9kQ2mXc8L'));
    $this->assertNull(ApplicationPasswordListBuilder::selectorFromSearch(''));
  }

}
