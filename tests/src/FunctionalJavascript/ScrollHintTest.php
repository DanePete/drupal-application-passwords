<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\FunctionalJavascript;

use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\FunctionalJavascriptTests\WebDriverTestBase;
use Drupal\user\UserInterface;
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
  protected $defaultTheme = 'stark';

  /**
   * The cue shows while columns are out of view, and only then.
   *
   * Under each core admin theme this codebase has: Claro (Drupal 11 core;
   * contrib on 12) and Default Admin, which puts every table in a scroll box
   * of its own inside the module's.
   */
  public function testHintFollowsOverflow(): void {
    $owner = $this->drupalCreateUser(['use application passwords', 'access site reports'], 'acme-owner');
    \Drupal::service(ApplicationPasswordManagerInterface::class)->create($owner, 'Northwind nightly sync', [
      'permissions' => ['access site reports'],
      'allowed_ips' => ['203.0.113.0/24'],
    ]);
    $this->drupalLogin($owner);

    $themes = array_values(array_intersect(['claro', 'default_admin'], array_keys($this->container->get('extension.list.theme')->getList())));
    $this->assertNotEmpty($themes, 'This codebase has a core admin theme.');
    foreach ($themes as $theme) {
      $this->container->get('theme_installer')->install([$theme]);
      $this->config('system.theme')->set('default', $theme)->save();
      $this->assertHintFollowsOverflow($owner, $theme);
    }
  }

  /**
   * Checks the cue on the owner's page in one theme.
   */
  private function assertHintFollowsOverflow(UserInterface $owner, string $theme): void {
    $this->getSession()->resizeWindow(375, 800);
    $this->drupalGet("/user/{$owner->id()}/application-passwords");
    $this->assertSame($theme, $this->getSession()->evaluateScript('drupalSettings.ajaxPageState.theme'));
    $this->assertNotNull($this->assertSession()->waitForElement('css', '.application-passwords-scroll-shell .application-passwords-scroll-hint'));
    $hint = "document.querySelector('.application-passwords-scroll-hint')";
    // Every box that can scroll: the module's, and a theme's inside it.
    $boxes = "[document.querySelector('.application-passwords-scroll'), ...document.querySelectorAll('.application-passwords-scroll div')]";
    $this->assertJsCondition("!$hint.hidden", 10000, "The cue shows while the table overflows ($theme).");
    $this->assertSame('true', $this->getSession()->evaluateScript("$hint.getAttribute('aria-hidden')"));

    $this->getSession()->executeScript("$boxes.forEach((box) => { box.scrollLeft = box.scrollWidth; });");
    $this->assertJsCondition("$hint.hidden", 10000, "The cue hides at the end ($theme).");
    $this->getSession()->executeScript("$boxes.forEach((box) => { box.scrollLeft = 0; });");
    $this->assertJsCondition("!$hint.hidden", 10000, "The cue returns when scrolled back ($theme).");

    // Wide enough for every column: no cue, measured on resize alone.
    $this->getSession()->resizeWindow(1800, 900);
    $this->assertJsCondition("$hint.hidden", 10000, "No cue when nothing is out of view ($theme).");
  }

}
