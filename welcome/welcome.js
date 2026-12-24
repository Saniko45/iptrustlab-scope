const SETTINGS_STORAGE_KEY = 'settings';
const IS_EXT = Boolean(typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id);

let activeCatalog = null;

async function loadLocaleCatalog(language) {
  if (!IS_EXT) {
    activeCatalog = null;
    document.documentElement.lang = language === 'de' ? 'de' : 'en';
    return;
  }
  if (language !== 'de' && language !== 'en') {
    activeCatalog = null;
    document.documentElement.lang = (chrome.i18n.getUILanguage() || 'en').slice(0, 2);
    return;
  }
  const response = await fetch(chrome.runtime.getURL(`_locales/${language}/messages.json`));
  activeCatalog = await response.json();
  document.documentElement.lang = language;
}

function t(key) {
  if (activeCatalog && activeCatalog[key] && typeof activeCatalog[key].message === 'string') {
    return activeCatalog[key].message;
  }
  if (IS_EXT && chrome.i18n && chrome.i18n.getMessage) {
    return chrome.i18n.getMessage(key) || key;
  }
  return key;
}

function applyTranslations() {
  document.title = t('welcomeHeading');
  document.querySelectorAll('[data-i18n]').forEach((node) => {
    node.textContent = t(node.getAttribute('data-i18n'));
  });
  document.querySelectorAll('[data-i18n-aria-label]').forEach((node) => {
    node.setAttribute('aria-label', t(node.getAttribute('data-i18n-aria-label')));
  });
}

async function initWelcome() {
  const select = document.getElementById('welcomeLangSelect');
  let lang = 'auto';
  if (IS_EXT) {
    const stored = await chrome.storage.local.get(SETTINGS_STORAGE_KEY);
    lang = (stored && stored[SETTINGS_STORAGE_KEY] && stored[SETTINGS_STORAGE_KEY].language) || 'auto';
  }
  select.value = lang;
  await loadLocaleCatalog(lang);
  applyTranslations();

  select.addEventListener('change', async () => {
    const next = select.value;
    if (IS_EXT) {
      const stored = await chrome.storage.local.get(SETTINGS_STORAGE_KEY);
      const cur = (stored && stored[SETTINGS_STORAGE_KEY]) || {};
      await chrome.storage.local.set({ [SETTINGS_STORAGE_KEY]: { ...cur, language: next } });
    }
    await loadLocaleCatalog(next);
    applyTranslations();
  });

  document.getElementById('openAdvancedBtn').addEventListener('click', () => {
    if (IS_EXT) chrome.runtime.openOptionsPage();
    else window.open('../options/options.html', '_blank');
  });

  document.getElementById('understoodBtn').addEventListener('click', () => {
    window.close();
  });
}

document.addEventListener('DOMContentLoaded', () => {
  initWelcome().catch((err) => console.error('Welcome init error:', err));
});
