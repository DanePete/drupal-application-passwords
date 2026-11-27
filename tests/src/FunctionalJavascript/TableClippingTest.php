<?php

declare(strict_types=1);

namespace Drupal\Tests\application_passwords\FunctionalJavascript;

use Drupal\FunctionalJavascriptTests\WebDriverTestBase;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests that the sideways-scrolling box never cuts off part of its table.
 *
 * The box scrolls sideways, which makes it clip vertically too. Default
 * Admin, like Gin, pulls its own table wrapper up by half a rem, and on a
 * form nothing above the wrapper takes that up, so the top 8 px of the Route
 * groups caption was cut off and its R read as a K.
 */
#[Group('application_passwords')]
#[RunTestsInSeparateProcesses]
final class TableClippingTest extends WebDriverTestBase {

  /**
   * {@inheritdoc}
   *
   * The block module puts the form inside the system main block, where
   * Default Admin removes the padding that would otherwise hide the problem.
   */
  protected static $modules = ['application_passwords', 'block'];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * The Route groups caption is whole in each core admin theme, wide or narrow.
   */
  public function testRouteGroupsCaptionIsWhole(): void {
    $this->drupalLogin($this->drupalCreateUser(['administer application passwords'], 'acme-admin'));

    // Claro ships with Drupal 11 core but not 12; Default Admin with both.
    $themes = array_values(array_intersect(['claro', 'default_admin'], array_keys($this->container->get('extension.list.theme')->getList())));
    $this->assertNotEmpty($themes, 'This codebase has a core admin theme.');
    foreach ($themes as $theme) {
      $this->container->get('theme_installer')->install([$theme]);
      $this->config('system.theme')->set('default', $theme)->save();
      foreach ([[1440, 900], [375, 800]] as [$width, $height]) {
        $this->getSession()->resizeWindow($width, $height);
        $this->drupalGet('/admin/config/people/application-passwords');
        $this->assertStringContainsString("/core/themes/$theme/", $this->getSession()->getPage()->getContent(), "The page is in $theme.");
        // The behavior has wrapped the box: the page is laid out as shown.
        $this->assertNotNull($this->assertSession()->waitForElement('css', '.application-passwords-scroll-shell'));
        $caption = $this->assertSession()->elementExists('css', '.application-passwords-route-groups caption');
        $this->assertSame('Route groups', $caption->getText());
        $this->assertSame('', $this->clipping('.application-passwords-route-groups caption'), "The caption is whole in $theme at $width px.");
      }
    }
  }

  /**
   * Says how much of an element a clipping ancestor cuts off.
   *
   * Every ancestor up to the module's scroll box that clips its overflow is
   * compared with the element's border box.
   *
   * @param string $selector
   *   A CSS selector for the element.
   *
   * @return string
   *   Each clipping ancestor and how far the element reaches past it, or an
   *   empty string when nothing is cut off.
   */
  private function clipping(string $selector): string {
    $selector = json_encode($selector);
    return (string) $this->getSession()->evaluateScript(<<<JS
      (() => {
        const element = document.querySelector($selector);
        const rect = element.getBoundingClientRect();
        const cut = [];
        for (let box = element.parentElement; box; box = box.parentElement) {
          const style = getComputedStyle(box);
          if (style.overflowX !== 'visible' || style.overflowY !== 'visible') {
            const outer = box.getBoundingClientRect();
            const top = outer.top + box.clientTop;
            const bottom = top + box.clientHeight;
            const name = box.tagName.toLowerCase() + '.' + [...box.classList].join('.');
            if (rect.top < top - 0.5) {
              cut.push(name + ' cuts off ' + (top - rect.top).toFixed(1) + 'px at the top');
            }
            if (rect.bottom > bottom + 0.5) {
              cut.push(name + ' cuts off ' + (rect.bottom - bottom).toFixed(1) + 'px at the bottom');
            }
          }
          if (box.matches('.application-passwords-scroll')) {
            break;
          }
        }
        return cut.join('; ');
      })()
      JS);
  }

}
