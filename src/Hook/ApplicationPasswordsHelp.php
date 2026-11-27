<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Hook;

use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;

/**
 * Help text for application passwords.
 */
final class ApplicationPasswordsHelp {

  use StringTranslationTrait;

  /**
   * Implements hook_help().
   */
  #[Hook('help')]
  public function help(string $route_name, RouteMatchInterface $route_match): ?string {
    switch ($route_name) {
      case 'help.page.application_passwords':
        $output = '<h2>' . $this->t('About') . '</h2>';
        $output .= '<p>' . $this->t('Application Passwords gives each user named, revocable credentials for the site’s APIs, so apps, scripts, CI jobs and AI agents (MCP clients) never need the account password. Each password is shown once, stored only as a hash, and can be limited to some APIs, some of the owner’s roles, some of the owner’s permissions and some IP addresses, and set to expire.') . '</p>';
        $output .= '<h2>' . $this->t('Uses') . '</h2>';
        $output .= '<dl>';
        $output .= '<dt>' . $this->t('Creating a password') . '</dt>';
        $output .= '<dd>' . $this->t('Users with the "Use application passwords" permission create them on the <em>Application passwords</em> tab of their account. Users with "Create application passwords for other accounts" can create them for another account, such as a service account, limited to the permissions and roles both hold; the account is emailed. Drush can create them too: <code>drush application-passwords:create</code>.') . '</dd>';
        $output .= '<dt>' . $this->t('Using a password') . '</dt>';
        $output .= '<dd>' . $this->t('Clients send it with HTTP Basic authentication, with the account name as user name, or as <code>Authorization: Bearer</code>. It works on JSON:API, on REST resources that accept application passwords or basic_auth, and on the route groups set on the <a href=":settings">settings page</a>, which include groups for GraphQL and MCP Server. It never works on the login, password reset or account edit pages, or on any admin page, and it can never change an account password or email address or cancel an account. A password limited to permissions acts with no roles but "authenticated", so checks that look at roles refuse it.', [':settings' => Url::fromRoute('application_passwords.settings')->toString()]) . '</dd>';
        $output .= '<dt>' . $this->t('Revoking a password') . '</dt>';
        $output .= '<dd>' . $this->t('Owners revoke one or all from their tab; users with "View and revoke any application password" can also use the <a href=":overview">overview of all passwords</a>, whose search finds the password a leaked line of text belongs to. A revoked password fails on the next request. All of an account’s passwords are revoked when it is blocked or deleted, and, by default, when its password changes; so are the passwords it created for other accounts.', [':overview' => Url::fromRoute('entity.application_password.collection')->toString()]) . '</dd>';
        $output .= '</dl>';
        return $output;
    }
    return NULL;
  }

}
