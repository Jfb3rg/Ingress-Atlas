// Runs before the page is drawn so a saved light or dark theme does not flash.
// No saved choice means "Auto": the page follows the system setting.
(() => {
  const key = 'ingress-atlas:theme';
  const themes = ['auto', 'light', 'dark'];
  const names = { auto: 'Auto', light: 'Ljust', dark: 'Mörkt' };
  const root = document.documentElement;
  let theme = 'auto';
  try {
    const saved = localStorage.getItem(key);
    if (themes.includes(saved)) theme = saved;
  } catch {
    // Without storage the page simply follows the system setting.
  }

  function apply() {
    if (theme === 'auto') root.removeAttribute('data-theme');
    else root.dataset.theme = theme;
    const button = document.getElementById('theme-toggle');
    if (!button) return;
    button.dataset.theme = theme;
    button.querySelector('span').textContent = names[theme];
    button.title = 'Tema: ' + names[theme] + '. Klicka för att byta.';
    button.setAttribute('aria-label', button.title);
  }

  apply();
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    document.getElementById('theme-toggle')?.addEventListener('click', () => {
      theme = themes[(themes.indexOf(theme) + 1) % themes.length];
      try {
        if (theme === 'auto') localStorage.removeItem(key);
        else localStorage.setItem(key, theme);
      } catch {
        // The choice still applies until the page is reloaded.
      }
      apply();
    });
  });
})();
