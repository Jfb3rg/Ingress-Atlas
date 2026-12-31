// Every list starts minimised; its heading is a button that opens and closes it.
for (const button of document.querySelectorAll('[data-fold] .fold')) {
  button.addEventListener('click', () => {
    const open = button.closest('[data-fold]').toggleAttribute('data-open');
    button.setAttribute('aria-expanded', String(open));
  });
}
