<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Form;

use Drupal\application_passwords\Token\Token;
use Drupal\Core\Form\FormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Url;

/**
 * The search box above the overview of all application passwords.
 *
 * It posts and redirects rather than searching by GET: someone tracing a
 * leaked password pastes whatever they found (a header, an .env line, JSON,
 * a URL with credentials), and the redirect keeps only the public
 * identifier, so the secret never lands in a URL, a server access log or
 * the browser history. Text that might hold a secret but names no password
 * is dropped, not echoed. Form caching is off, so nothing typed here is
 * stored.
 */
final class OverviewFilterForm extends FormBase {

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'application_passwords_overview_filter';
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   *
   * @return array<string, mixed>
   *   The form.
   */
  public function buildForm(array $form, FormStateInterface $form_state): array {
    $form_state->disableCache();
    $current = trim((string) $this->getRequest()->query->get('search', ''));
    $form['#attributes']['class'][] = 'application-passwords-filter';
    $form['#cache']['contexts'][] = 'url.query_args:search';
    $form['search'] = [
      '#type' => 'search',
      '#title' => $this->t('Find by user name or password'),
      '#description' => $this->t('Paste a password, or a line holding one, found in a log or a repository to see whose it is; or its identifier (dap_…). Only the identifier is kept in the address.'),
      // Never echo text that may hold a secret, even from a hand-made URL.
      '#default_value' => Token::mayContainSecret($current) && !preg_match('/^' . Token::PREFIX . '[0-9A-Za-z]{12}$/', $current) ? '' : $current,
      '#size' => 40,
      // Room for a pasted log line or header block: the form only POSTs, and
      // a longer paste would be cut off with the password in it.
      '#maxlength' => 4096,
      '#attributes' => ['autocomplete' => 'off'],
    ];
    $form['actions'] = ['#type' => 'actions'];
    $form['actions']['submit'] = [
      '#type' => 'submit',
      '#value' => $this->t('Search'),
    ];
    if ($this->getRequest()->query->has('search')) {
      $form['actions']['reset'] = [
        '#type' => 'link',
        '#title' => $this->t('Reset'),
        '#url' => Url::fromRoute('entity.application_password.collection'),
        '#attributes' => ['class' => ['button']],
      ];
    }
    return $form;
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   */
  public function submitForm(array &$form, FormStateInterface $form_state): void {
    $search = trim((string) $form_state->getValue('search'));
    $query = [];
    $selector = Token::findSelector($search);
    if ($selector !== NULL) {
      $query = ['search' => Token::PREFIX . $selector];
    }
    elseif (Token::mayContainSecret($search)) {
      $this->messenger()->addWarning($this->t('No application password or identifier was found in that text, and nothing from it was kept. If it held a secret of another kind, treat that secret as exposed.'));
    }
    elseif (mb_strlen($search) > 60) {
      $this->messenger()->addWarning($this->t('That is neither a user name nor an application password, so nothing was searched.'));
    }
    elseif ($search !== '') {
      $query = ['search' => $search];
    }
    $form_state->setRedirect('entity.application_password.collection', [], $query === [] ? [] : ['query' => $query]);
  }

}
