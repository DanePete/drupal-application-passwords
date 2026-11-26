<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\Kernel;

use Psr\Log\AbstractLogger;

/**
 * Collects log messages, with their placeholders replaced.
 */
final class CollectingLogger extends AbstractLogger {

  /**
   * Messages logged, with placeholders replaced.
   *
   * @var string[]
   */
  public array $messages = [];

  /**
   * {@inheritdoc}
   *
   * @param mixed $level
   *   The level.
   * @param string|\Stringable $message
   *   The message.
   * @param array<string, mixed> $context
   *   The context.
   */
  public function log($level, string|\Stringable $message, array $context = []): void {
    $replacements = array_filter($context, static fn (string $key): bool => str_starts_with($key, '@'), ARRAY_FILTER_USE_KEY);
    $this->messages[] = strtr((string) $message, array_map('strval', $replacements));
  }

  /**
   * Returns the messages that contain a piece of text.
   *
   * @return string[]
   *   The matching messages.
   */
  public function matching(string $text): array {
    return array_values(array_filter($this->messages, static fn (string $message): bool => str_contains($message, $text)));
  }

}
