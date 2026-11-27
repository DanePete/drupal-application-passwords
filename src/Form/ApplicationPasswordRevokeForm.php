<?php

declare(strict_types=1);

namespace Drupal\application_passwords\Form;

use Drupal\application_passwords\ApplicationPasswordDisplay;
use Drupal\application_passwords\ApplicationPasswordInterface;
use Drupal\application_passwords\ApplicationPasswordManagerInterface;
use Drupal\application_passwords\Event\ApplicationPasswordEvents;
use Drupal\Core\Entity\ContentEntityDeleteForm;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\Core\Url;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Confirms and revokes one application password.
 */
class ApplicationPasswordRevokeForm extends ContentEntityDeleteForm {

  /**
   * The application password manager.
   */
  protected ApplicationPasswordManagerInterface $manager;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    $form = parent::create($container);
    $form->manager = $container->get(ApplicationPasswordManagerInterface::class);
    return $form;
  }

  /**
   * {@inheritdoc}
   */
  public function getQuestion(): TranslatableMarkup {
    return $this->t('Revoke the application password %label?', ['%label' => (string) $this->getEntity()->label()]);
  }

  /**
   * {@inheritdoc}
   */
  public function getDescription(): TranslatableMarkup {
    return $this->t('Anything using it stops working on its next request. This cannot be undone.');
  }

  /**
   * {@inheritdoc}
   */
  public function getConfirmText(): TranslatableMarkup {
    return $this->t('Revoke');
  }

  /**
   * {@inheritdoc}
   */
  public function getCancelUrl(): Url {
    return ApplicationPasswordDisplay::userPageUrl((int) $this->getApplicationPassword()->getOwnerId());
  }

  /**
   * {@inheritdoc}
   */
  protected function getRedirectUrl(): Url {
    return $this->getCancelUrl();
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
    $password = $this->getApplicationPassword();
    $reason = (int) $password->getOwnerId() === (int) $this->currentUser()->id()
      ? ApplicationPasswordEvents::REASON_OWNER
      : ApplicationPasswordEvents::REASON_ADMINISTRATOR;
    $this->manager->revoke($password, $reason);
    $this->messenger()->addStatus($this->t('Revoked the application password %label.', ['%label' => (string) $password->label()]));
    $form_state->setRedirectUrl($this->getRedirectUrl());
  }

  /**
   * Returns the application password being revoked.
   */
  protected function getApplicationPassword(): ApplicationPasswordInterface {
    $entity = $this->getEntity();
    assert($entity instanceof ApplicationPasswordInterface);
    return $entity;
  }

}
