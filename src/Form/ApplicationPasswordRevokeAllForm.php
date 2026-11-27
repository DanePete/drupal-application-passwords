<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Form;

use Drupal\application_passwords\ApplicationPasswordDisplay;
use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\Core\DependencyInjection\AutowireTrait;
use Drupal\Core\Form\ConfirmFormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\Url;
use Drupal\user\UserInterface;

/**
 * Confirms and revokes every application password of one account.
 */
final class ApplicationPasswordRevokeAllForm extends ConfirmFormBase {

  use AutowireTrait;

  /**
   * The account whose passwords are revoked.
   */
  protected ?UserInterface $user = NULL;

  /**
   * Constructs the form.
   */
  public function __construct(
    protected ApplicationPasswordManagerInterface $manager,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'application_passwords_revoke_all_form';
  }

  /**
   * {@inheritdoc}
   *
   * @param array<string, mixed> $form
   *   The form.
   * @param \Drupal\Core\Form\FormStateInterface $form_state
   *   The form state.
   * @param \Drupal\user\UserInterface|null $user
   *   The account.
   *
   * @return array<string, mixed>
   *   The form.
   */
  public function buildForm(array $form, FormStateInterface $form_state, ?UserInterface $user = NULL): array {
    $this->user = $user;
    $form = parent::buildForm($form, $form_state);
    if ($user && $this->manager->countForUser((int) $user->id()) === 0) {
      $form['description']['#markup'] = $this->t('There are no application passwords to revoke.');
      $form['actions']['submit']['#access'] = FALSE;
    }
    return $form;
  }

  /**
   * {@inheritdoc}
   */
  public function getQuestion(): TranslatableMarkup {
    $count = $this->user ? $this->manager->countForUser((int) $this->user->id()) : 0;
    return $this->formatPlural($count,
      'Revoke the application password of %name?',
      'Revoke all @count application passwords of %name?',
      ['%name' => (string) $this->user?->getDisplayName()]);
  }

  /**
   * {@inheritdoc}
   */
  public function getDescription(): TranslatableMarkup {
    return $this->t('Everything using them stops working on its next request. This cannot be undone.');
  }

  /**
   * {@inheritdoc}
   */
  public function getConfirmText(): TranslatableMarkup {
    return $this->t('Revoke all');
  }

  /**
   * {@inheritdoc}
   */
  public function getCancelUrl(): Url {
    return ApplicationPasswordDisplay::userPageUrl((int) $this->user?->id());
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
    assert($this->user instanceof UserInterface);
    $reason = (int) $this->user->id() === (int) $this->currentUser()->id()
      ? ApplicationPasswordEvents::REASON_OWNER
      : ApplicationPasswordEvents::REASON_ADMINISTRATOR;
    $count = $this->manager->revokeAllForUser((int) $this->user->id(), $reason);
    $this->messenger()->addStatus($this->formatPlural($count, 'Revoked 1 application password.', 'Revoked @count application passwords.'));
    $form_state->setRedirectUrl($this->getCancelUrl());
  }

}
