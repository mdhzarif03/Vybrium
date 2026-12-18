// Minimal i18n: navigation and headline strings. Anything without a translation falls back to English.
// To add a language: add a dictionary below and an entry in LANGUAGES. Contributions welcome (see docs/CONTRIBUTING.md).
export const LANGUAGES = { en: 'English', bn: 'বাংলা (partial)' };
const DICT = {
  bn: {
    'nav.dashboard': 'ড্যাশবোর্ড', 'nav.vault': 'পাসওয়ার্ড ভল্ট', 'nav.authenticator': 'অথেন্টিকেটর', 'nav.generator': 'জেনারেটর',
    'nav.security': 'নিরাপত্তা বিশ্লেষণ', 'nav.identity': 'ডিজিটাল আইডেন্টিটি ম্যাপ', 'nav.devices': 'ডিভাইস ও সেশন', 'nav.activity': 'কার্যকলাপ',
    'nav.sync': 'সিঙ্ক ও ব্যাকআপ', 'nav.settings': 'সেটিংস', 'nav.extension': 'ব্রাউজার এক্সটেনশন',
    'action.lock': 'লক করুন', 'action.logout': 'লগ আউট', 'action.search': 'খুঁজুন',
  },
};
let lang = 'en';
export const setLanguage = (l) => { lang = DICT[l] ? l : 'en'; document.documentElement.lang = lang; };
export const t = (key, fallback) => DICT[lang]?.[key] || fallback;
