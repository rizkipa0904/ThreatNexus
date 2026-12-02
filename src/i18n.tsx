import React, { createContext, useContext, useState } from 'react';
import { Language } from '../shared/types';

interface I18nContextValue {
  lang: Language;
  setLang: (lang: Language) => void;
  // Note: t(enText, idText) — English is primary default, Indonesian is secondary
  t: (enText: string, idText: string) => string;
}

const LANG_STORAGE_KEY = 'aegisowl_enterprise_lang';

const I18nContext = createContext<I18nContextValue>({
  lang: 'en',
  setLang: () => {},
  t: (enText) => enText,
});

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [lang, setLangState] = useState<Language>(() => {
    try {
      const saved = localStorage.getItem(LANG_STORAGE_KEY);
      return saved === 'id' ? 'id' : 'en'; // Default strictly English!
    } catch {
      return 'en';
    }
  });

  const setLang = (next: Language) => {
    setLangState(next);
    try {
      localStorage.setItem(LANG_STORAGE_KEY, next);
      document.documentElement.lang = next;
    } catch {
      // ignore
    }
  };

  const t = (enText: string, idText: string) => (lang === 'id' ? idText : enText);

  return (
    <I18nContext.Provider value={{ lang, setLang, t }}>
      {children}
    </I18nContext.Provider>
  );
};

export function useI18n() {
  return useContext(I18nContext);
}
