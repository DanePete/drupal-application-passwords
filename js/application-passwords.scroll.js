/**
 * @file
 * A visible cue that a wide table continues off to the side.
 *
 * Tables keep their columns at every width and scroll sideways in their own
 * box. A native scrollbar is too weak a hint, and on touch screens it may not
 * show until the user is already scrolling, so a chevron is pinned to the
 * trailing edge while more columns are out of view. It lives in a positioned
 * shell outside the scroller, so it does not scroll away with the content,
 * and a ResizeObserver remeasures when the box first gets a width (inside a
 * collapsed element it measures zero) or the window changes.
 *
 * Some admin themes put every table in a scroll box of their own (Default
 * Admin does), inside the module's. The cue follows whichever box really
 * scrolls, or it would never show there.
 */
((Drupal, once) => {
  /**
   * Finds the box that scrolls the table sideways.
   *
   * @param {HTMLElement} scroller
   *   The module's own scroller.
   *
   * @return {HTMLElement}
   *   A theme's scroll box between the scroller and its table, if there is
   *   one, else the scroller itself.
   */
  function scrollBox(scroller) {
    // A hidden table is a theme's sticky header copy, not the content.
    const table = scroller.querySelector('table:not([hidden])');
    let box = table ? table.parentElement : null;
    while (box && box !== scroller) {
      const { overflowX } = getComputedStyle(box);
      if (overflowX === 'auto' || overflowX === 'scroll') {
        return box;
      }
      box = box.parentElement;
    }
    return scroller;
  }

  /**
   * Wraps a scroller in a shell holding the cue, and keeps the cue current.
   *
   * @param {HTMLElement} scroller
   *   The element that scrolls sideways.
   */
  function enhance(scroller) {
    const rtl = getComputedStyle(scroller).direction === 'rtl';
    const shell = document.createElement('div');
    shell.className = 'application-passwords-scroll-shell';
    scroller.parentNode.insertBefore(shell, scroller);
    shell.appendChild(scroller);

    const hint = document.createElement('span');
    hint.className = 'application-passwords-scroll-hint';
    // Decorative: screen readers reach every column without scrolling.
    hint.setAttribute('aria-hidden', 'true');
    hint.textContent = rtl ? '«' : '»';
    hint.hidden = true;
    shell.appendChild(hint);

    const box = scrollBox(scroller);
    const update = () => {
      // In right-to-left documents scrollLeft runs from 0 to negative.
      const remaining =
        box.scrollWidth - box.clientWidth - Math.abs(box.scrollLeft);
      hint.hidden = remaining <= 2;
    };
    box.addEventListener('scroll', update, { passive: true });
    if (window.ResizeObserver) {
      new ResizeObserver(update).observe(box);
    } else {
      window.addEventListener('resize', update);
    }
    update();
  }

  /**
   * Adds the side-scroll cue to application password tables.
   *
   * @type {Drupal~behavior}
   *
   * @prop {Drupal~behaviorAttach} attach
   *   Wraps each table scroller and shows the cue while it overflows.
   */
  Drupal.behaviors.applicationPasswordsScrollHint = {
    attach(context) {
      once(
        'application-passwords-scroll',
        '.application-passwords-scroll',
        context,
      ).forEach(enhance);
    },
  };
})(Drupal, once);
