<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\FunctionalJavascript;

use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\FunctionalJavascriptTests\WebDriverTestBase;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the cue that a narrow table scrolls sideways.
 */
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class ScrollHintTest extends WebDriverTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['application_passwords'];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'claro';

  /**
   * The cue shows while columns are out of view, and only then.
   */
  public function testHintFollowsOverflow(): void {
    $owner = $this->drupalCreateUser(['use application passwords', 'access site reports'], 'acme-owner');
    \Drupal::service(ApplicationPasswordManagerInterface::class)->create($owner, 'Northwind nightly sync', [
      'permissions' => ['access site reports'],
      'allowed_ips' => ['203.0.113.0/24'],
    ]);
    $this->drupalLogin($owner);

    $this->getSession()->resizeWindow(375, 800);
    $this->drupalGet("/user/{$owner->id()}/application-passwords");
    $this->assertNotNull($this->assertSession()->waitForElement('css', '.application-passwords-scroll-shell .application-passwords-scroll-hint'));
    $hint = "document.querySelector('.application-passwords-scroll-hint')";
    $scroller = "document.querySelector('.application-passwords-scroll')";
    $this->assertJsCondition("!$hint.hidden", 10000, 'The cue shows while the table overflows.');
    $this->assertSame('true', $this->getSession()->evaluateScript("$hint.getAttribute('aria-hidden')"));

    $this->getSession()->executeScript("$scroller.scrollLeft = $scroller.scrollWidth;");
    $this->assertJsCondition("$hint.hidden", 10000, 'The cue hides at the end.');
    $this->getSession()->executeScript("$scroller.scrollLeft = 0;");
    $this->assertJsCondition("!$hint.hidden", 10000, 'The cue returns when scrolled back.');

    // Wide enough for every column: no cue, measured on resize alone.
    $this->getSession()->resizeWindow(1800, 900);
    $this->assertJsCondition("$hint.hidden", 10000, 'No cue when nothing is out of view.');
  }

}
