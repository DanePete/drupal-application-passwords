<?php

declare(strict_types=1);

namespace Drupal\application_passwords\PageCache;

use Drupal\application_passwords\Token\Token;
use Drupal\Core\PageCache\RequestPolicyInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * Keeps requests carrying an application password out of the page cache.
 *
 * Page Cache runs before authentication and, without a session cookie, would
 * otherwise both serve such a request an anonymous page and store the
 * authenticated response for anonymous visitors. basic_auth ships the same
 * policy for its own credentials, but this module must not depend on
 * basic_auth being installed. Core also uses this policy to send
 * "Cache-Control: private, no-cache", which keeps proxies and CDNs from
 * caching the response.
 */
final class DisallowApplicationPasswordRequests implements RequestPolicyInterface {

  /**
   * {@inheritdoc}
   */
  public function check(Request $request): ?string {
    $password = $request->headers->get('PHP_AUTH_PW');
    if ($password !== NULL && Token::parse($password) !== NULL) {
      return self::DENY;
    }
    $authorization = $request->headers->get('Authorization');
    if ($authorization !== NULL && strncasecmp($authorization, 'Bearer ', 7) === 0 && Token::parse(substr($authorization, 7)) !== NULL) {
      return self::DENY;
    }
    return NULL;
  }

}
