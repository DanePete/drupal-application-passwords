<?php

declare(strict_types=1);

namespace Drupal\application_passwords;

use Drupal\Core\Entity\Sql\SqlContentEntityStorageSchema;
use Drupal\Core\Field\FieldStorageDefinitionInterface;

/**
 * Adds the indexes authentication and cron depend on.
 *
 * The selector gets a unique key because every authenticated request looks a
 * password up by it; expiry and last-used get indexes for the cron purges.
 */
class ApplicationPasswordStorageSchema extends SqlContentEntityStorageSchema {

  /**
   * {@inheritdoc}
   *
   * @param \Drupal\Core\Field\FieldStorageDefinitionInterface $storage_definition
   *   The field storage definition.
   * @param string $table_name
   *   The table name.
   * @param string[] $column_mapping
   *   A mapping of field column names to database column names.
   *
   * @return array<string, mixed>
   *   The schema definition for the table.
   */
  protected function getSharedTableFieldSchema(FieldStorageDefinitionInterface $storage_definition, $table_name, array $column_mapping): array {
    $schema = parent::getSharedTableFieldSchema($storage_definition, $table_name, $column_mapping);

    if ($table_name === $this->storage->getBaseTable()) {
      switch ($storage_definition->getName()) {
        case 'selector':
          $this->addSharedTableFieldUniqueKey($storage_definition, $schema);
          break;

        case 'uid':
          $this->addSharedTableFieldIndex($storage_definition, $schema, TRUE);
          break;

        // Both are NULL until set, so the index must not force NOT NULL.
        case 'expires':
        case 'last_used':
          $this->addSharedTableFieldIndex($storage_definition, $schema);
          break;
      }
    }

    return $schema;
  }

}
