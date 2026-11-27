<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Token;

use Random\Randomizer;

/**
 * An application password: a public lookup selector plus a secret.
 *
 * The format is "dap_", a 12-character selector, a 32-character secret and a
 * 6-character checksum, all base62: 54 characters, for example
 * "dap_3fJ9kQ2mXc8Ld1Wq7Zr0Ns4Yb6Vt5Ug2Hp9Ke3Aj7Mx1Cf0aB12Cd".
 *
 * Why this shape:
 * - The selector is stored in plain text with a unique index, so checking a
 *   password is one indexed lookup and one constant-time comparison.
 *   WordPress instead verifies the password against every stored hash the
 *   user has.
 * - The secret carries about 190 bits from a cryptographically secure
 *   generator. Against an offline attack on a leaked database, SHA-256 of
 *   such a secret is as unbreakable as bcrypt, while bcrypt at PHP 8.4's
 *   default cost would add about 215 ms of CPU to every API request.
 *   WordPress 6.8 made the same change (wp_fast_hash) for the same reason.
 * - The fixed prefix and the CRC32 checksum are there for secret scanners:
 *   once the format is registered with one, it can find leaked passwords
 *   with almost no false positives. They also let the server discard typos
 *   and junk without a database query. A normal account password will
 *   practically never match the format, which is how this provider and core's
 *   basic_auth share the same Authorization header.
 */
final class Token {

  /**
   * The fixed prefix every application password starts with.
   */
  public const PREFIX = 'dap_';

  /**
   * Length of the public lookup selector.
   */
  public const SELECTOR_LENGTH = 12;

  /**
   * Length of the secret part.
   */
  public const SECRET_LENGTH = 32;

  /**
   * Length of the base62 CRC32 checksum.
   */
  public const CHECKSUM_LENGTH = 6;

  /**
   * Total length of a well-formed application password.
   */
  public const LENGTH = 54;

  /**
   * The base62 alphabet.
   */
  public const ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

  /**
   * Prefix of stored hashes, so the algorithm can change later.
   */
  public const HASH_PREFIX = 'sha256:';

  /**
   * Constructs a token.
   *
   * @param string $selector
   *   The public lookup selector.
   * @param string $secret
   *   The secret part.
   */
  private function __construct(
    public readonly string $selector,
    #[\SensitiveParameter]
    private readonly string $secret,
  ) {}

  /**
   * Generates a new random token.
   *
   * Randomizer's default engine is the secure generator behind
   * random_bytes(), and getBytesFromString() picks uniformly from the
   * alphabet.
   */
  public static function generate(): self {
    $randomizer = new Randomizer();
    return new self(
      $randomizer->getBytesFromString(self::ALPHABET, self::SELECTOR_LENGTH),
      $randomizer->getBytesFromString(self::ALPHABET, self::SECRET_LENGTH),
    );
  }

  /**
   * Parses a string, returning NULL unless it is a well-formed token.
   *
   * Surrounding whitespace is ignored because passwords are often pasted
   * with a trailing newline.
   */
  public static function parse(#[\SensitiveParameter] string $value): ?self {
    $value = trim($value);
    if (strlen($value) !== self::LENGTH || !str_starts_with($value, self::PREFIX)) {
      return NULL;
    }
    $body = substr($value, strlen(self::PREFIX));
    if (strspn($body, self::ALPHABET) !== strlen($body)) {
      return NULL;
    }
    $payload = substr($value, 0, -self::CHECKSUM_LENGTH);
    if (!hash_equals(self::checksum($payload), substr($value, -self::CHECKSUM_LENGTH))) {
      return NULL;
    }
    return new self(
      substr($body, 0, self::SELECTOR_LENGTH),
      substr($body, self::SELECTOR_LENGTH, self::SECRET_LENGTH),
    );
  }

  /**
   * Checks whether a string looks like a public selector.
   */
  public static function isSelector(string $value): bool {
    return strlen($value) === self::SELECTOR_LENGTH && strspn($value, self::ALPHABET) === self::SELECTOR_LENGTH;
  }

  /**
   * Finds the selector of an application password anywhere in a text.
   *
   * For tracing a leak: the text may be a log line, a header, an .env line,
   * JSON, a URL with credentials, "user:password", quoted, or an HTTP Basic
   * header whose credentials are base64-encoded. Whole, valid passwords win
   * over a bare "dap_<selector>" identifier.
   *
   * @return string|null
   *   The selector, or NULL when the text holds no recognizable password or
   *   identifier.
   */
  public static function findSelector(#[\SensitiveParameter] string $text): ?string {
    $candidates = [$text, rawurldecode($text)];
    if (preg_match_all('/\bBasic\s+([A-Za-z0-9+\/]{8,}={0,2})/i', $text, $matches)) {
      foreach ($matches[1] as $encoded) {
        $decoded = base64_decode($encoded, TRUE);
        if (is_string($decoded) && $decoded !== '') {
          $candidates[] = $decoded;
        }
      }
    }
    // A JSON document may hold the password behind \u escapes; search its
    // decoded strings too.
    $json = json_decode($text, TRUE);
    if (is_array($json)) {
      array_walk_recursive($json, static function ($value) use (&$candidates): void {
        if (is_string($value)) {
          $candidates[] = $value;
        }
      });
    }

    foreach ($candidates as $candidate) {
      if (preg_match_all('/dap_[0-9A-Za-z]{50}/', $candidate, $matches)) {
        foreach ($matches[0] as $value) {
          if ($token = self::parse($value)) {
            return $token->selector;
          }
        }
      }
    }
    foreach ($candidates as $candidate) {
      if (preg_match('/dap_([0-9A-Za-z]{12})/', $candidate, $match)) {
        return $match[1];
      }
    }
    return NULL;
  }

  /**
   * Whether a text may contain a secret, so it must never reach a URL.
   *
   * True for anything mentioning the prefix, any run of 32 or more letters
   * and digits (a secret without its prefix, or another credential), and
   * HTTP Basic credentials.
   */
  public static function mayContainSecret(#[\SensitiveParameter] string $text): bool {
    return stripos($text, self::PREFIX) !== FALSE
      || preg_match('/[0-9A-Za-z]{32,}/', $text) === 1
      || preg_match('/\bBasic\s+[A-Za-z0-9+\/]{8,}/i', $text) === 1;
  }

  /**
   * Returns the identifier shown to people: the prefix and selector.
   *
   * It identifies a password in lists and logs without revealing the secret,
   * so a leaked string can be matched to the password to revoke.
   */
  public static function displayIdentifier(string $selector): string {
    return self::PREFIX . $selector . '…';
  }

  /**
   * Returns the full token string, shown to the owner exactly once.
   */
  public function toString(): string {
    $payload = self::PREFIX . $this->selector . $this->secret;
    return $payload . self::checksum($payload);
  }

  /**
   * Returns the value to store: a SHA-256 of the selector and secret.
   */
  public function hash(): string {
    return self::HASH_PREFIX . hash('sha256', $this->selector . $this->secret);
  }

  /**
   * Compares this token with a stored hash in constant time.
   */
  public function matches(string $stored_hash): bool {
    return hash_equals($stored_hash, $this->hash());
  }

  /**
   * Computes the base62 CRC32 checksum of a payload, zero-padded to 6.
   */
  public static function checksum(string $payload): string {
    $value = crc32($payload);
    $checksum = '';
    for ($i = 0; $i < self::CHECKSUM_LENGTH; $i++) {
      $checksum = self::ALPHABET[$value % 62] . $checksum;
      $value = intdiv($value, 62);
    }
    return $checksum;
  }

  /**
   * Keeps the secret out of var_dump(), debug output and error pages.
   *
   * @return array<string, string>
   *   The selector, and a placeholder for the secret.
   */
  public function __debugInfo(): array {
    return ['selector' => $this->selector, 'secret' => '(redacted)'];
  }

  /**
   * Refuses serialization, so a token can never reach a cache or form state.
   *
   * @return array<string, string>
   *   Never returns.
   */
  public function __serialize(): array {
    throw new \LogicException('Application password tokens must never be serialized.');
  }

}
