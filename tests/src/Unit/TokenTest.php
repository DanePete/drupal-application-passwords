<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Unit;

use Drupal\application_passwords\Token\Token;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;

/**
 * Tests the application password format, parsing and hashing.
 */
#[CoversClass(Token::class)]
#[Group('application_passwords')]
final class TokenTest extends UnitTestCase {

  /**
   * Generated tokens have the documented shape and round-trip.
   */
  public function testGenerateShapeAndRoundTrip(): void {
    $token = Token::generate();
    $string = $token->toString();

    $this->assertSame(Token::LENGTH, strlen($string));
    $this->assertStringStartsWith('dap_', $string);
    $this->assertMatchesRegularExpression('/^dap_[0-9A-Za-z]{50}$/', $string);
    $this->assertSame(Token::SELECTOR_LENGTH, strlen($token->selector));
    $this->assertStringStartsWith('dap_' . $token->selector, $string);

    $parsed = Token::parse($string);
    $this->assertNotNull($parsed);
    $this->assertSame($token->selector, $parsed->selector);
    $this->assertSame($string, $parsed->toString());
    $this->assertSame($token->hash(), $parsed->hash());
  }

  /**
   * Many generated tokens never collide and use the whole alphabet.
   */
  public function testGenerateIsRandom(): void {
    $strings = [];
    $characters = [];
    for ($i = 0; $i < 2000; $i++) {
      $string = Token::generate()->toString();
      $strings[$string] = TRUE;
      $characters += array_fill_keys(str_split(substr($string, 4, 44)), TRUE);
    }
    $this->assertCount(2000, $strings);
    // 2000 tokens x 44 random characters: every base62 character appears.
    $this->assertCount(62, $characters);
  }

  /**
   * The hash is a prefixed SHA-256 and never contains the secret.
   */
  public function testHash(): void {
    $token = Token::generate();
    $string = $token->toString();
    $secret = substr($string, 4 + Token::SELECTOR_LENGTH, Token::SECRET_LENGTH);
    $hash = $token->hash();

    $this->assertMatchesRegularExpression('/^sha256:[0-9a-f]{64}$/', $hash);
    $this->assertSame('sha256:' . hash('sha256', $token->selector . $secret), $hash);
    $this->assertStringNotContainsString($secret, $hash);
    $this->assertTrue($token->matches($hash));
    $this->assertFalse($token->matches(Token::generate()->hash()));
    $this->assertFalse($token->matches(''));
  }

  /**
   * Surrounding whitespace from a paste is ignored.
   */
  public function testParseTrimsWhitespace(): void {
    $string = Token::generate()->toString();
    $this->assertNotNull(Token::parse("  $string\n"));
    $this->assertNotNull(Token::parse("\t$string\r\n"));
  }

  /**
   * Malformed values are rejected without exceptions.
   */
  #[DataProvider('providerMalformed')]
  public function testParseRejectsMalformed(string $value): void {
    $this->assertNull(Token::parse($value));
  }

  /**
   * Malformed values.
   *
   * @return array<string, array{string}>
   *   Test cases.
   */
  public static function providerMalformed(): array {
    $valid = 'dap_' . str_repeat('a', 44);
    $valid .= Token::checksum($valid);
    $flip_last = substr($valid, 0, -1) . (substr($valid, -1) === 'a' ? 'b' : 'a');
    $flip_secret = substr($valid, 0, 20) . (substr($valid, 20, 1) === 'a' ? 'b' : 'a') . substr($valid, 21);
    return [
      'empty' => [''],
      'ordinary password' => ['correct horse battery staple'],
      'wrong prefix' => ['dax_' . substr($valid, 4)],
      'uppercase prefix' => ['DAP_' . substr($valid, 4)],
      'too short' => [substr($valid, 0, -1)],
      'too long' => [$valid . 'a'],
      'bad checksum' => [$flip_last],
      'secret changed, checksum stale' => [$flip_secret],
      'non base62 character' => [substr($valid, 0, 10) . '-' . substr($valid, 11)],
      'inner whitespace' => [substr($valid, 0, 10) . ' ' . substr($valid, 11)],
      'multibyte' => ['dap_' . str_repeat('é', 25)],
      'null byte' => [substr($valid, 0, 10) . "\0" . substr($valid, 11)],
    ];
  }

  /**
   * The checksum is six base62 characters, zero-padded.
   */
  public function testChecksum(): void {
    $this->assertMatchesRegularExpression('/^[0-9A-Za-z]{6}$/', Token::checksum('dap_x'));
    $zero = '';
    // crc32('') is 0, which pads to six zeros.
    $this->assertSame('000000', Token::checksum($zero));
    $this->assertNotSame(Token::checksum('dap_a'), Token::checksum('dap_b'));
  }

  /**
   * Selectors are recognized by length and alphabet only.
   */
  public function testIsSelector(): void {
    $this->assertTrue(Token::isSelector(Token::generate()->selector));
    $this->assertFalse(Token::isSelector('short'));
    $this->assertFalse(Token::isSelector('abcdefghijk!'));
    $this->assertFalse(Token::isSelector('abcdefghijklm'));
    $this->assertSame('dap_abcdefghijkl…', Token::displayIdentifier('abcdefghijkl'));
  }

  /**
   * A token never leaks its secret through debugging or serialization.
   */
  public function testSecretNeverLeaks(): void {
    $token = Token::generate();
    $secret = substr($token->toString(), 4 + Token::SELECTOR_LENGTH, Token::SECRET_LENGTH);
    $this->assertStringNotContainsString($secret, print_r($token, TRUE));
    $this->assertStringNotContainsString($secret, var_export($token->__debugInfo(), TRUE));

    $this->expectException(\LogicException::class);
    serialize($token);
  }

}
