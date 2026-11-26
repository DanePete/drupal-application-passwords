<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\application_passwords\Form\OverviewFilterForm;
use Drupal\application_passwords\Token\Token;
use Drupal\Core\Cache\CacheableMetadata;
use Drupal\Core\Entity\EntityInterface;
use Drupal\Core\Entity\EntityListBuilder;
use Drupal\Core\Entity\EntityTypeInterface;
use Drupal\Core\Form\FormBuilderInterface;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Lists every application password, for administrators.
 *
 * The search box takes a user name, or a password or its identifier, so a
 * string found in a log or a public repository can be traced to the password
 * to revoke without anyone having to know which account it belongs to.
 */
class ApplicationPasswordListBuilder extends EntityListBuilder {

  /**
   * {@inheritdoc}
   */
  protected $limit = 50;

  /**
   * The display helper.
   */
  protected ApplicationPasswordDisplay $display;

  /**
   * The form builder.
   */
  protected FormBuilderInterface $formBuilder;

  /**
   * The request stack.
   */
  protected RequestStack $requestStack;

  /**
   * {@inheritdoc}
   */
  public static function createInstance(ContainerInterface $container, EntityTypeInterface $entity_type): static {
    $instance = parent::createInstance($container, $entity_type);
    $instance->display = $container->get(ApplicationPasswordDisplay::class);
    $instance->formBuilder = $container->get('form_builder');
    $instance->requestStack = $container->get('request_stack');
    return $instance;
  }

  /**
   * {@inheritdoc}
   *
   * @return int[]|string[]
   *   Entity IDs, newest first, filtered by the search.
   */
  protected function getEntityIds(): array {
    $query = $this->getStorage()->getQuery()
      ->accessCheck(TRUE)
      ->sort('created', 'DESC')
      ->sort('id', 'DESC');

    $search = $this->getSearch();
    if ($search !== '') {
      if (preg_match('/^' . Token::PREFIX . '([0-9A-Za-z]{12})$/', $search, $match)) {
        $query->condition('selector', $match[1]);
      }
      elseif (Token::mayContainSecret($search)) {
        // Only identifiers and user names are searched by address; anything
        // that may be a secret was never meant to be in it.
        $query->condition('id', 0);
      }
      elseif (Token::isSelector($search)) {
        // A bare 12-character string could be a selector or a user name.
        $query->condition($query->orConditionGroup()
          ->condition('selector', $search)
          ->condition('uid.entity.name', $search, 'CONTAINS'));
      }
      else {
        $query->condition('uid.entity.name', $search, 'CONTAINS');
      }
    }

    if ($this->limit) {
      $query->pager($this->limit);
    }
    return $query->execute();
  }

  /**
   * {@inheritdoc}
   *
   * @return array<string, mixed>
   *   The render array.
   */
  public function render(): array {
    $build['filter'] = $this->formBuilder->getForm(OverviewFilterForm::class);
    /** @var \Drupal\application_passwords\ApplicationPasswordInterface[] $passwords */
    $passwords = $this->load();
    $search = $this->getSearch();
    $empty = match (TRUE) {
      $search === '' => $this->t('No application passwords have been created yet.'),
      Token::mayContainSecret($search) && !preg_match('/^' . Token::PREFIX . '[0-9A-Za-z]{12}$/', $search) => $this->t('That search was ignored because it may contain a secret. Use the search box, which keeps only the identifier.'),
      default => $this->t('No application passwords match the search.'),
    };
    $build['table'] = $this->display->buildTable($passwords, TRUE, $empty);
    $build['table']['#cache']['contexts'][] = 'url.query_args:search';
    $build['table']['#cache']['contexts'][] = 'url.query_args.pagers';
    $build['pager'] = ['#type' => 'pager'];
    return $build;
  }

  /**
   * {@inheritdoc}
   *
   * The table builds its own revoke links.
   *
   * @return array<string, mixed>
   *   The operations.
   */
  public function getDefaultOperations(EntityInterface $entity, ?CacheableMetadata $cacheability = NULL): array {
    return [];
  }

  /**
   * Returns the selector a text names: a password or identifier, anywhere.
   *
   * See Token::findSelector() for the shapes it understands; a bare
   * 12-character selector on its own is accepted too.
   */
  public static function selectorFromSearch(#[\SensitiveParameter] string $search): ?string {
    $search = trim($search);
    return Token::findSelector($search) ?? (Token::isSelector($search) ? $search : NULL);
  }

  /**
   * Returns the current search text.
   */
  protected function getSearch(): string {
    return trim((string) $this->requestStack->getCurrentRequest()?->query->get('search', ''));
  }

}
