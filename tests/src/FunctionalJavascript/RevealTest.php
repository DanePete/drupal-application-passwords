<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\FunctionalJavascript;

use Drupal\application_passwords\Token\Token;
use Drupal\FunctionalJavascriptTests\WebDriverTestBase;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the copy button on the page that shows a new password.
 *
 * The test site is not a secure context, so the browser offers no clipboard;
 * each test stubs one in, which makes both outcomes deterministic.
 */
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class RevealTest extends WebDriverTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['application_passwords'];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $owner = $this->drupalCreateUser(['use application passwords'], 'acme-owner');
    $this->drupalLogin($owner);
    $this->drupalGet("/user/{$owner->id()}/application-passwords/add");
    $this->submitForm(['label' => 'Acme laptop'], 'Create application password');
  }

  /**
   * Copying puts the password on the clipboard and says so.
   */
  public function testCopy(): void {
    $button = $this->assertSession()->waitForElementVisible('css', '[data-application-passwords-copy]');
    $this->assertNotNull($button, 'JavaScript reveals the copy button.');
    $token = $this->assertSession()->elementExists('css', '[data-application-passwords-value]')->getValue();
    $this->assertIsString($token);
    $this->assertNotNull(Token::parse($token));

    $this->getSession()->executeScript(<<<'JS'
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: (text) => { window.acmeCopied = text; return Promise.resolve(); } },
      });
      JS);
    $button->click();
    $this->assertJsCondition('window.acmeCopied !== undefined');
    $this->assertSame($token, $this->getSession()->evaluateScript('window.acmeCopied'));
    $this->assertJsCondition("document.getElementById('drupal-live-announce').textContent.includes('Application password copied to the clipboard.')");
    $this->assertSession()->elementTextEquals('css', '[data-application-passwords-status]', 'Copied');
    $this->assertSame('true', $this->assertSession()->elementExists('css', '[data-application-passwords-status]')->getAttribute('aria-hidden'));
  }

  /**
   * Without clipboard access the field is selected and the user is told how.
   */
  public function testFallback(): void {
    $button = $this->assertSession()->waitForElementVisible('css', '[data-application-passwords-copy]');
    $this->assertNotNull($button);
    $this->getSession()->executeScript(<<<'JS'
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: () => Promise.reject(new Error('Denied')) },
      });
      document.execCommand = () => false;
      document.activeElement.blur();
      JS);
    $button->click();
    $this->assertJsCondition("document.getElementById('drupal-live-announce').textContent.includes('Press Ctrl+C, or Command+C on a Mac, to copy the selected application password.')");
    $this->assertTrue($this->getSession()->evaluateScript(<<<'JS'
      (() => {
        const input = document.querySelector('[data-application-passwords-value]');
        return document.activeElement === input && input.selectionStart === 0 && input.selectionEnd === input.value.length;
      })()
      JS));
    $this->assertSession()->elementTextEquals('css', '[data-application-passwords-status]', '');
  }

  /**
   * Focusing the field, by keyboard or click, selects the whole password.
   */
  public function testFocusSelectsAll(): void {
    $this->assertNotNull($this->assertSession()->waitForElementVisible('css', '[data-application-passwords-copy]'));
    $this->assertTrue($this->getSession()->evaluateScript(<<<'JS'
      (() => {
        const input = document.querySelector('[data-application-passwords-value]');
        input.setSelectionRange(0, 0);
        input.blur();
        input.focus();
        return input.selectionStart === 0 && input.selectionEnd === input.value.length;
      })()
      JS));
  }

}
