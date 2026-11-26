/**
 * @file
 * Copy button for a newly created application password.
 *
 * The button is hidden in the markup and shown here, so without JavaScript
 * the page still works: the password sits in a read-only field to select and
 * copy by hand. Clipboard access needs a secure context; elsewhere the field
 * is selected and the user is told to press the copy shortcut.
 */
((Drupal, once) => {
  /**
   * Writes text to the clipboard, falling back to the legacy copy command.
   *
   * @param {HTMLInputElement} input
   *   The field holding the password, already selected.
   *
   * @return {Promise<boolean>}
   *   Whether the text reached the clipboard.
   */
  async function copy(input) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(input.value);
        return true;
      } catch (error) {
        // Permission denied or no secure context: try the fallback.
      }
    }
    try {
      return document.execCommand('copy');
    } catch (error) {
      return false;
    }
  }

  /**
   * Attaches the copy button and select-on-focus to the reveal page.
   *
   * @type {Drupal~behavior}
   *
   * @prop {Drupal~behaviorAttach} attach
   *   Shows the copy button and wires it to the password field.
   */
  Drupal.behaviors.applicationPasswordsReveal = {
    attach(context) {
      once(
        'application-passwords-reveal',
        '[data-application-passwords-copy]',
        context,
      ).forEach((button) => {
        const input = document.getElementById(
          button.getAttribute('aria-controls'),
        );
        if (!input) {
          return;
        }
        const status = button.parentElement.querySelector(
          '[data-application-passwords-status]',
        );

        input.addEventListener('focus', () => input.select());
        button.hidden = false;
        button.addEventListener('click', async () => {
          input.focus();
          input.select();
          const copied = await copy(input);
          const message = copied
            ? Drupal.t('Application password copied to the clipboard.')
            : Drupal.t(
                'Press Ctrl+C, or Command+C on a Mac, to copy the selected application password.',
              );
          // Visible text for sighted users; the announcement for screen
          // readers. The status text is aria-hidden so it is not read twice.
          if (status) {
            status.textContent = copied ? Drupal.t('Copied') : '';
          }
          Drupal.announce(message);
        });
      });
    },
  };
})(Drupal, once);
