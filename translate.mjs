import { createHash } from 'node:crypto';

export const SUPPORTED_APP_LANGS = new Set([
  'en', 'ru', 'de', 'fr', 'es', 'it', 'pl', 'uk', 'cs', 'sk',
  'pt', 'nl', 'da', 'sv', 'nb', 'fi', 'et', 'lv', 'lt', 'ro',
  'bg', 'hu', 'el', 'hr', 'sl', 'sr', 'bs', 'sq', 'mk', 'tr', 'is'
]);

export function normalizeAppLang(raw, fallback = '') {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  let code = raw.trim().split(/[-_]/)[0].toLowerCase();
  if (code === 'no' || code === 'nn') code = 'nb';
  if (code === 'ua') code = 'uk';
  if (code === 'cz') code = 'cs';
  if (code === 'gr') code = 'el';
  return SUPPORTED_APP_LANGS.has(code) ? code : fallback;
}

// Единый выключатель функции автоперевода сообщений (код оставлен в запасе, отображение и перевод отключены):
export const CHAT_TRANSLATION_ENABLED = false;

const PHRASE_TABLE = {
  training: {
    en: 'Training', ru: 'Тренировка', de: 'Training', fr: 'Entraînement', es: 'Entrenamiento',
    it: 'Allenamento', pl: 'Trening', uk: 'Тренування', cs: 'Trénink', sk: 'Tréning',
    pt: 'Treino', nl: 'Training', da: 'Træning', sv: 'Träning', nb: 'Trening',
    fi: 'Harjoitus', et: 'Treening', lv: 'Treniņš', lt: 'Treniruotė', ro: 'Antrenament',
    bg: 'Тренировка', hu: 'Edzés', el: 'Προπόνηση', hr: 'Trening', sl: 'Trening',
    sr: 'Тренинг', bs: 'Trening', sq: 'Stërvitje', mk: 'Тренинг', tr: 'Antrenman', is: 'Æfing'
  },
  lesson: {
    en: 'Class', ru: 'Занятие', de: 'Unterricht', fr: 'Cours', es: 'Clase',
    it: 'Lezione', pl: 'Zajęcia', uk: 'Заняття', cs: 'Lekce', sk: 'Lekcia',
    pt: 'Aula', nl: 'Les', da: 'Undervisning', sv: 'Lektion', nb: 'Time',
    fi: 'Oppitunti', et: 'Tund', lv: 'Nodarbība', lt: 'Pamoka', ro: 'Lecție',
    bg: 'Занимание', hu: 'Óra', el: 'Μάθημα', hr: 'Sat', sl: 'Ura',
    sr: 'Час', bs: 'Čas', sq: 'Mësim', mk: 'Час', tr: 'Ders', is: 'Kennslustund'
  },
  rehearsal: {
    en: 'Rehearsal', ru: 'Репетиция', de: 'Probe', fr: 'Répétition', es: 'Ensayo',
    it: 'Prova', pl: 'Próba', uk: 'Репетиція', cs: 'Zkouška', sk: 'Skúška',
    pt: 'Ensaio', nl: 'Repetitie', da: 'Prøve', sv: 'Repetition', nb: 'Øvelse',
    fi: 'Harjoitus', et: 'Proov', lv: 'Mēģinājums', lt: 'Repeticija', ro: 'Repetiție',
    bg: 'Репетиция', hu: 'Próba', el: 'Πρόβα', hr: 'Proba', sl: 'Vaja',
    sr: 'Проба', bs: 'Proba', sq: 'Provë', mk: 'Проба', tr: 'Prova', is: 'Æfing'
  },
  performance: {
    en: 'Performance', ru: 'Выступление', de: 'Auftritt', fr: 'Spectacle', es: 'Actuación',
    it: 'Esibizione', pl: 'Występ', uk: 'Виступ', cs: 'Vystoupení', sk: 'Vystúpenie',
    pt: 'Atuação', nl: 'Optreden', da: 'Optræden', sv: 'Uppträdande', nb: 'Opptreden',
    fi: 'Esitys', et: 'Esinemine', lv: 'Uzstāšanās', lt: 'Pasirodymas', ro: 'Spectacol',
    bg: 'Изпълнение', hu: 'Fellépés', el: 'Παράσταση', hr: 'Nastup', sl: 'Nastop',
    sr: 'Наступ', bs: 'Nastup', sq: 'Shfaqje', mk: 'Настап', tr: 'Gösteri', is: 'Sýning'
  },
  tomorrowTraining: {
    en: 'Training tomorrow', ru: 'Завтра тренировка', de: 'Morgen Training', fr: 'Entraînement demain', es: 'Mañana entrenamiento',
    it: 'Domani allenamento', pl: 'Jutro trening', uk: 'Завтра тренування', cs: 'Zítra trénink', sk: 'Zajtra tréning',
    pt: 'Treino amanhã', nl: 'Morgen training', da: 'Træning i morgen', sv: 'Träning imorgon', nb: 'Trening i morgen',
    fi: 'Huomenna harjoitus', et: 'Homme treening', lv: 'Rīt treniņš', lt: 'Rytoj treniruotė', ro: 'Mâine antrenament',
    bg: 'Утре тренировка', hu: 'Holnap edzés', el: 'Αύριο προπόνηση', hr: 'Sutra trening', sl: 'Jutri trening',
    sr: 'Сутра тренинг', bs: 'Sutra trening', sq: 'Nesër stërvitje', mk: 'Утре тренинг', tr: 'Yarın antrenman', is: 'Æfing á morgun'
  },
  todayTraining: {
    en: 'Training today', ru: 'Сегодня тренировка', de: 'Heute Training', fr: "Entraînement aujourd'hui", es: 'Hoy entrenamiento',
    it: 'Oggi allenamento', pl: 'Dzisiaj trening', uk: 'Сьогодні тренування', cs: 'Dnes trénink', sk: 'Dnes tréning',
    pt: 'Treino hoje', nl: 'Vandaag training', da: 'Træning i dag', sv: 'Träning idag', nb: 'Trening i dag',
    fi: 'Tänään harjoitus', et: 'Täna treening', lv: 'Šodien treniņš', lt: 'Šiandien treniruotė', ro: 'Astăzi antrenament',
    bg: 'Днес тренировка', hu: 'Ma edzés', el: 'Σήμερα προπόνηση', hr: 'Danas trening', sl: 'Danes trening',
    sr: 'Данас тренинг', bs: 'Danas trening', sq: 'Sot stërvitje', mk: 'Денес тренинг', tr: 'Bugün antrenman', is: 'Æfing í dag'
  },
  trainingCancelled: {
    en: 'Training cancelled', ru: 'Тренировка отменена', de: 'Training abgesagt', fr: 'Entraînement annulé', es: 'Entrenamiento cancelado',
    it: 'Allenamento annullato', pl: 'Trening odwołany', uk: 'Тренування скасовано', cs: 'Trénink zrušen', sk: 'Tréning zrušený',
    pt: 'Treino cancelado', nl: 'Training geannuleerd', da: 'Træning aflyst', sv: 'Träning inställd', nb: 'Trening avlyst',
    fi: 'Harjoitus peruttu', et: 'Treening tühistatud', lv: 'Treniņš atcelts', lt: 'Treniruotė atšaukta', ro: 'Antrenament anulat',
    bg: 'Тренировката е отменена', hu: 'Edzés elmarad', el: 'Η προπόνηση ακυρώθηκε', hr: 'Trening otkazan', sl: 'Trening odpovedan',
    sr: 'Тренинг отказан', bs: 'Trening otkazan', sq: 'Stërvitja u anulua', mk: 'Тренингот е откажан', tr: 'Antrenman iptal edildi', is: 'Æfing fellur niður'
  },
  tomorrowRehearsal: {
    en: 'Rehearsal tomorrow', ru: 'Завтра репетиция', de: 'Morgen Probe', fr: 'Répétition demain', es: 'Mañana ensayo',
    it: 'Domani prova', pl: 'Jutro próba', uk: 'Завтра репетиція', cs: 'Zítra zkouška', sk: 'Zajtra skúška',
    pt: 'Ensaio amanhã', nl: 'Morgen repetitie', da: 'Prøve i morgen', sv: 'Repetition imorgon', nb: 'Øvelse i morgen',
    fi: 'Huomenna harjoitus', et: 'Homme proov', lv: 'Rīt mēģinājums', lt: 'Rytoj repeticija', ro: 'Mâine repetiție',
    bg: 'Утре репетиция', hu: 'Holnap próba', el: 'Αύριο πρόβα', hr: 'Sutra proba', sl: 'Jutri vaja',
    sr: 'Сутра проба', bs: 'Sutra proba', sq: 'Nesër provë', mk: 'Утре проба', tr: 'Yarın prova', is: 'Æfing á morgun'
  },
  generalChat: {
    en: 'General chat', ru: 'Общий чат', de: 'Allgemeiner Chat', fr: 'Discussion générale', es: 'Chat general',
    it: 'Chat generale', pl: 'Czat ogólny', uk: 'Загальний чат', cs: 'Obecný chat', sk: 'Všeobecný chat',
    pt: 'Chat geral', nl: 'Algemene chat', da: 'Generel chat', sv: 'Allmän chatt', nb: 'Generell chat',
    fi: 'Yleinen keskustelu', et: 'Üldvestlus', lv: 'Kopējā tērzēšana', lt: 'Bendras pokalbis', ro: 'Chat general',
    bg: 'Общ чат', hu: 'Általános csevegés', el: 'Γενική συνομιλία', hr: 'Opći chat', sl: 'Splošni klepet',
    sr: 'Општи чет', bs: 'Opći chat', sq: 'Biseda e përgjithshme', mk: 'Општ разговор', tr: 'Genel sohbet', is: 'Almennt spjall'
  },
  ownerThankYouGift: {
    en: 'Thank you for being with us! Enjoy 1 free month!',
    ru: 'Спасибо, что вы с нами! Дарю вам 1 месяц бесплатно!',
    de: 'Danke, dass du bei uns bist! Wir schenken dir 1 Monat kostenlos!',
    fr: 'Merci d’être avec nous ! Profitez d’un mois gratuit !',
    es: '¡Gracias por estar con nosotros! ¡Disfruta de 1 mes gratis!',
    it: 'Grazie per essere con noi! Ti regaliamo 1 mese gratis!',
    pl: 'Dziękujemy, że jesteś z nami! Dajemy Ci 1 miesiąc gratis!',
    uk: 'Дякуємо, що ви з нами! Даруємо вам 1 місяць безкоштовно!',
    cs: 'Děkujeme, že jste s námi! Darujeme vám 1 měsíc zdarma!',
    sk: 'Ďakujeme, že ste s nami! Darujeme vám 1 mesiac zadarmo!',
    pt: 'Obrigado por estar connosco! Oferecemos 1 mês grátis!',
    nl: 'Bedankt dat je bij ons bent! Je krijgt 1 maand gratis!',
    da: 'Tak fordi du er hos os! Du får 1 måned gratis!',
    sv: 'Tack för att du är med oss! Du får 1 månad gratis!',
    nb: 'Takk for at du er med oss! Du får 1 måned gratis!',
    fi: 'Kiitos, että olet kanssamme! Saat 1 kuukauden ilmaiseksi!',
    et: 'Aitäh, et oled meiega! Kingime sulle 1 tasuta kuu!',
    lv: 'Paldies, ka esat ar mums! Dāvinām jums 1 mēnesi bez maksas!',
    lt: 'Ačiū, kad esate su mumis! Dovanojame jums 1 nemokamą mėnesį!',
    ro: 'Vă mulțumim că sunteți alături de noi! Vă oferim 1 lună gratuit!',
    bg: 'Благодарим ви, че сте с нас! Подаряваме ви 1 месец безплатно!',
    hu: 'Köszönjük, hogy velünk vagy! 1 ingyenes hónapot ajándékozunk!',
    el: 'Ευχαριστούμε που είστε μαζί μας! Σας κάνουμε δώρο 1 μήνα δωρεάν!',
    hr: 'Hvala što ste s nama! Poklanjamo vam 1 mjesec besplatno!',
    sl: 'Hvala, ker ste z nami! Podarjamo vam 1 mesec brezplačno!',
    sr: 'Хвала што сте са нама! Поклањамо вам 1 месец бесплатно!',
    bs: 'Hvala što ste s nama! Poklanjamo vam 1 mjesec besplatno!',
    sq: 'Faleminderit që jeni me ne! Ju dhurojmë 1 muaj falas!',
    mk: 'Ви благодариме што сте со нас! Ви подаруваме 1 месец бесплатно!',
    tr: 'Bizimle olduğunuz için teşekkürler! Size 1 ay ücretsiz hediye ediyoruz!',
    is: 'Takk fyrir að vera með okkur! Við gefum þér 1 mánuð ókeypis!'
  },
  ownerPlatformUpdate: {
    en: 'Platform update', ru: 'Обновление платформы', de: 'Plattform-Update', fr: 'Mise à jour de la plateforme',
    es: 'Actualización de la plataforma', it: 'Aggiornamento della piattaforma', pl: 'Aktualizacja platformy',
    uk: 'Оновлення платформи', cs: 'Aktualizace platformy', sk: 'Aktualizácia platformy', pt: 'Atualização da plataforma',
    nl: 'Platform-update', da: 'Platformopdatering', sv: 'Plattformsuppdatering', nb: 'Plattformoppdatering',
    fi: 'Alustan päivitys', et: 'Platvormi uuendus', lv: 'Platformas atjauninājums', lt: 'Platformos atnaujinimas',
    ro: 'Actualizare platformă', bg: 'Обновление на платформата', hu: 'Platformfrissítés', el: 'Ενημέρωση πλατφόρμας',
    hr: 'Ažuriranje platforme', sl: 'Posodobitev platforme', sr: 'Ажурирање платформе', bs: 'Ažuriranje platforme',
    sq: 'Përditësim i platformës', mk: 'Ажурирање на платформата', tr: 'Platform güncellemesi', is: 'Uppfærsla á kerfi'
  },
  atTime: {
    en: 'at', ru: 'в', de: 'um', fr: 'à', es: 'a las',
    it: 'alle', pl: 'o', uk: 'о', cs: 'v', sk: 'o',
    pt: 'às', nl: 'om', da: 'kl.', sv: 'kl.', nb: 'kl.',
    fi: 'klo', et: 'kell', lv: 'plkst.', lt: '', ro: 'la',
    bg: 'в', hu: '', el: 'στις', hr: 'u', sl: 'ob',
    sr: 'у', bs: 'u', sq: 'në', mk: 'во', tr: 'saat', is: 'kl.'
  }
};

const REVERSE_LOOKUP = new Map();
for (const [concept, map] of Object.entries(PHRASE_TABLE)) {
  if (concept === 'atTime') continue;
  for (const val of Object.values(map)) {
    const norm = val.trim().toLowerCase().replace(/[.!?,;:]+$/g, '');
    if (norm && !REVERSE_LOOKUP.has(norm)) {
      REVERSE_LOOKUP.set(norm, concept);
    }
  }
}
// Extra Russian & multilingual natural variations
const EXTRA_ALIASES = [
  ['тренировка завтра', 'tomorrowTraining'],
  ['завтра занятие', 'tomorrowTraining'],
  ['занятие завтра', 'tomorrowTraining'],
  ['сегодня занятие', 'todayTraining'],
  ['занятие сегодня', 'todayTraining'],
  ['занятие отменено', 'trainingCancelled'],
  ['тренировки не будет', 'trainingCancelled'],
  ['репетиция завтра', 'tomorrowRehearsal'],
  ['спасибо что вы с нами', 'ownerThankYouGift'],
  ['дарю вам 1 месяц бесплатно', 'ownerThankYouGift'],
  ['подарок 1 месяц бесплатно', 'ownerThankYouGift'],
  ['обновление приложения', 'ownerPlatformUpdate'],
  ['важное объявление', 'ownerPlatformUpdate']
];
for (const [alias, concept] of EXTRA_ALIASES) {
  REVERSE_LOOKUP.set(alias, concept);
}

export function translateOfflinePhrase(rawText, targetLang) {
  const tl = normalizeAppLang(targetLang);
  if (!tl || typeof rawText !== 'string') return null;
  const trimmed = rawText.trim();
  if (!trimmed) return null;

  const trailingPunct = (trimmed.match(/([.!❕❓?]+)$/) || ['', ''])[1];
  const core = trimmed.slice(0, trimmed.length - trailingPunct.length).trim();
  const low = core.toLowerCase().replace(/\s+/g, ' ');

  const directConcept = REVERSE_LOOKUP.get(low);
  if (directConcept && PHRASE_TABLE[directConcept]?.[tl]) {
    return PHRASE_TABLE[directConcept][tl] + trailingPunct;
  }

  // Match "<phrase> (в|о|um|at|o|à|kl.)? HH:MM"
  const timeMatch = low.match(/^(.+?)\s+(?:в|во|о|об|у|um|at|à|a las|alle|o|om|kl\.|klo|kell|la|στις|u|në|saat)?\s*(\d{1,2}:\d{2})$/i);
  if (timeMatch) {
    const prefixNorm = timeMatch[1].trim().replace(/[,·-]+$/g, '').trim();
    const hhmm = timeMatch[2];
    const concept = REVERSE_LOOKUP.get(prefixNorm);
    if (concept && PHRASE_TABLE[concept]?.[tl]) {
      const base = PHRASE_TABLE[concept][tl];
      const prep = PHRASE_TABLE.atTime[tl] || '';
      return (prep ? `${base} ${prep} ${hhmm}` : `${base} ${hhmm}`) + trailingPunct;
    }
  }
  return null;
}

const memCache = new Map();
const inFlight = new Map();
const MAX_MEM_CACHE = 6000;

function makeCacheKey(targetLang, text) {
  const h = createHash('sha1').update(text).digest('hex');
  return `${targetLang}:${h}`;
}

function rememberMem(key, val) {
  if (memCache.size >= MAX_MEM_CACHE) {
    const oldest = memCache.keys().next().value;
    if (oldest) memCache.delete(oldest);
  }
  memCache.set(key, val);
}

export function initTranslationCache(db) {
  if (!db) return;
  db.exec(`
    CREATE TABLE IF NOT EXISTS translation_cache(
      cache_key TEXT PRIMARY KEY,
      translated TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );
  `);
}

function needsTranslation(text) {
  if (typeof text !== 'string') return false;
  const s = text.trim();
  if (!s || s.length > 4000) return false;
  if (/^https?:\/\/\S+$/i.test(s)) return false;
  // Must contain at least one letter (Latin, Cyrillic, Greek, etc.)
  return /\p{L}/u.test(s);
}

export async function translateText(db, rawText, targetLang, { sourceLang = '', allowNetwork = true, forceTranslate = false } = {}) {
  if (!CHAT_TRANSLATION_ENABLED && !forceTranslate) return typeof rawText === 'string' ? rawText : '';
  const tl = normalizeAppLang(targetLang);
  if (!tl || typeof rawText !== 'string') return rawText;
  const trimmed = rawText.trim();
  if (!needsTranslation(trimmed)) return rawText;
  const sl = normalizeAppLang(sourceLang);
  if (sl && sl === tl) return rawText;

  const offlineHit = translateOfflinePhrase(trimmed, tl);
  if (offlineHit) return offlineHit;

  const key = makeCacheKey(tl, trimmed);
  if (memCache.has(key)) return memCache.get(key);

  if (db) {
    try {
      const row = db.prepare('SELECT translated FROM translation_cache WHERE cache_key=?').get(key);
      if (row?.translated) {
        rememberMem(key, row.translated);
        return row.translated;
      }
    } catch {}
  }

  if (!allowNetwork || process.env.STEPTOGETHER_OFFLINE_TRANSLATE === '1') {
    return rawText;
  }

  if (inFlight.has(key)) {
    return inFlight.get(key);
  }

  const gtTarget = tl === 'nb' ? 'no' : tl;
  const gtSource = sl ? (sl === 'nb' ? 'no' : sl) : 'auto';
  const task = (async () => {
    try {
      const url = `https://translate.googleapis.com/translate_a/single?client=gtx&sl=${encodeURIComponent(gtSource)}&tl=${encodeURIComponent(gtTarget)}&dt=t&q=${encodeURIComponent(trimmed)}`;
      const resp = await fetch(url, {
        method: 'GET',
        headers: { 'User-Agent': 'Mozilla/5.0 StepTogether/1.1' },
        signal: AbortSignal.timeout(2200)
      });
      if (!resp.ok) return rawText;
      const json = await resp.json();
      if (!Array.isArray(json) || !Array.isArray(json[0])) return rawText;
      const detected = typeof json[2] === 'string' ? normalizeAppLang(json[2]) : '';
      const out = json[0].map((seg) => (Array.isArray(seg) && typeof seg[0] === 'string' ? seg[0] : '')).join('').trim();
      if (!out) return rawText;
      const finalVal = detected === tl ? rawText : out;
      rememberMem(key, finalVal);
      if (db) {
        try {
          db.prepare(
            'INSERT INTO translation_cache(cache_key,translated,updated_at) VALUES(?,?,?) ON CONFLICT(cache_key) DO UPDATE SET translated=excluded.translated,updated_at=excluded.updated_at'
          ).run(key, finalVal, Date.now());
        } catch {}
      }
      return finalVal;
    } catch {
      return rawText;
    } finally {
      inFlight.delete(key);
    }
  })();

  inFlight.set(key, task);
  return task;
}

export async function translateBatch(db, items, targetLang, opts = {}) {
  if (!CHAT_TRANSLATION_ENABLED && !opts?.forceTranslate) return Array.isArray(items) ? items.map((x) => (typeof x === 'string' ? x : x?.text || '')) : [];
  const tl = normalizeAppLang(targetLang);
  if (!tl || !Array.isArray(items) || !items.length) return items.map((x) => (typeof x === 'string' ? x : x?.text || ''));
  const unique = new Map();
  for (const entry of items) {
    const txt = typeof entry === 'string' ? entry : String(entry?.text || '');
    const sl = typeof entry === 'object' && entry ? String(entry.sourceLang || '') : '';
    const uKey = `${sl}|${txt}`;
    if (txt && !unique.has(uKey)) unique.set(uKey, { txt, sl });
  }
  const entries = [...unique.entries()];
  const CONCURRENCY = 8;
  const resolved = new Map();
  for (let i = 0; i < entries.length; i += CONCURRENCY) {
    const chunk = entries.slice(i, i + CONCURRENCY);
    const outs = await Promise.all(
      chunk.map(([, v]) => translateText(db, v.txt, tl, { ...opts, sourceLang: v.sl }))
    );
    chunk.forEach(([uKey], idx) => resolved.set(uKey, outs[idx]));
  }
  return items.map((entry) => {
    const txt = typeof entry === 'string' ? entry : String(entry?.text || '');
    const sl = typeof entry === 'object' && entry ? String(entry.sourceLang || '') : '';
    return resolved.get(`${sl}|${txt}`) ?? txt;
  });
}

export async function buildStateTranslationsMap(db, data, targetLang, viewerUserId = '', opts = {}) {
  if (!CHAT_TRANSLATION_ENABLED) return {};
  const tl = normalizeAppLang(targetLang);
  const out = {};
  if (!tl || !data || typeof data !== 'object') return out;

  const uniqueInputs = new Map();
  const collect = (text, sourceLang = '') => {
    if (typeof text !== 'string') return;
    const trimmed = text.trim();
    if (!needsTranslation(trimmed)) return;
    const sl = normalizeAppLang(sourceLang);
    if (sl && sl === tl) return;
    if (!uniqueInputs.has(trimmed)) uniqueInputs.set(trimmed, sl);
  };

  if (Array.isArray(data.messages)) {
    for (const m of data.messages) {
      collect(m?.text, m?.lang || '');
    }
  }
  if (Array.isArray(data.notices)) {
    for (const n of data.notices) {
      collect(n?.title, n?.lang || '');
      collect(n?.text, n?.lang || '');
    }
  }
  if (Array.isArray(data.events)) {
    for (const e of data.events) {
      collect(e?.title, e?.lang || '');
      collect(e?.note, e?.lang || '');
    }
  }
  if (Array.isArray(data.paymentReminders)) {
    for (const p of data.paymentReminders) {
      collect(p?.title, p?.lang || '');
      collect(p?.description, p?.lang || '');
    }
  }

  if (!uniqueInputs.size) return out;
  const list = [...uniqueInputs.entries()].map(([text, sourceLang]) => ({ text, sourceLang }));
  const translated = await translateBatch(db, list, tl, opts);
  list.forEach((item, idx) => {
    const tr = translated[idx];
    if (tr && tr !== item.text) {
      out[item.text] = tr;
    }
  });
  return out;
}

export async function localizeStateDataForLang(db, data, targetLang, viewerUserId = '', opts = {}) {
  if (!CHAT_TRANSLATION_ENABLED) return data;
  const tl = normalizeAppLang(targetLang);
  if (!tl || !data || typeof data !== 'object') return data;

  const jobs = [];
  const pushJob = (text, sourceLang, apply) => {
    if (typeof text === 'string' && needsTranslation(text)) {
      const sl = normalizeAppLang(sourceLang);
      if (sl && sl === tl) return;
      jobs.push({ text, sourceLang: sl, apply });
    }
  };

  const nextMessages = Array.isArray(data.messages) ? data.messages.map((m) => ({ ...m })) : data.messages;
  if (Array.isArray(nextMessages)) {
    for (const m of nextMessages) {
      if (viewerUserId && m.authorId === viewerUserId && (!m.lang || normalizeAppLang(m.lang) === tl)) continue;
      pushJob(m.text, m.lang || '', (tr) => {
        if (tr && tr !== m.text) {
          m.originalText = m.text;
          m.text = tr;
        }
      });
    }
  }

  const nextNotices = Array.isArray(data.notices) ? data.notices.map((n) => ({ ...n })) : data.notices;
  if (Array.isArray(nextNotices)) {
    for (const n of nextNotices) {
      pushJob(n.title, n.lang || '', (tr) => {
        if (tr && tr !== n.title) {
          n.originalTitle = n.title;
          n.title = tr;
        }
      });
      pushJob(n.text, n.lang || '', (tr) => {
        if (tr && tr !== n.text) {
          n.originalText = n.text;
          n.text = tr;
        }
      });
    }
  }

  const nextEvents = Array.isArray(data.events) ? data.events.map((e) => ({ ...e })) : data.events;
  if (Array.isArray(nextEvents)) {
    for (const e of nextEvents) {
      pushJob(e.title, e.lang || '', (tr) => {
        if (tr && tr !== e.title) {
          e.originalTitle = e.title;
          e.title = tr;
        }
      });
      pushJob(e.note, e.lang || '', (tr) => {
        if (tr && tr !== e.note) {
          e.originalNote = e.note;
          e.note = tr;
        }
      });
    }
  }

  const nextPayments = Array.isArray(data.paymentReminders) ? data.paymentReminders.map((p) => ({ ...p })) : data.paymentReminders;
  if (Array.isArray(nextPayments)) {
    for (const p of nextPayments) {
      pushJob(p.title, p.lang || '', (tr) => {
        if (tr && tr !== p.title) {
          p.originalTitle = p.title;
          p.title = tr;
        }
      });
      pushJob(p.description, p.lang || '', (tr) => {
        if (tr && tr !== p.description) {
          p.originalDescription = p.description;
          p.description = tr;
        }
      });
    }
  }

  if (!jobs.length) return data;
  const translated = await translateBatch(
    db,
    jobs.map((j) => ({ text: j.text, sourceLang: j.sourceLang })),
    tl,
    opts
  );
  jobs.forEach((j, idx) => j.apply(translated[idx]));

  return {
    ...data,
    messages: nextMessages,
    notices: nextNotices,
    events: nextEvents,
    paymentReminders: nextPayments
  };
}

export const ST_EMOJI_CATALOG = {
  emotions: [
    '😀','😃','😄','😁','😆','😅','😂','🤣','🥲','☺️','😊','😇','🙂','🙃','😉','😌',
    '😍','🥰','😘','😗','😙','😚','😋','😛','😝','😜','🤪','🤨','🧐','🤓','😎','🥸',
    '🤩','🥳','😏','😒','😞','😔','😟','😕','🙁','😣','😖','😫','😩','🥺','😢','😭',
    '😤','😠','😳','🥵','🥶','😱','😨','😰','😥','😓','🤗','🤔','🤭','🤫','🫡','😴'
  ],
  dance: [
    '💃','🕺','🩰','🤸‍♀️','🤸','🤸‍♂️','🧘‍♀️','🧘','🎭','🎪','🎨','🎬','🎤','🎧','🎼','🎹',
    '🥁','🎷','🎺','🎸','🪕','🎻','🎵','🎶','🎙️','🎚️','🎛️','📸','📷','📹','🎥','📽️',
    '🎞️','🎟️','🎫','🏆','🥇','🥈','🥉','🏅','🎖️','👑','💎','🌟','⭐','🌠','✨','💫',
    '🔥','⚡','💥','💯','🎯','🚀','🪄','🪩','🎗️','🏟️','🏃‍♀️','🏃','🤾‍♀️','🏋️‍♀️','🤺','⛸️',
    '🎿','🏊‍♀️','🚴‍♀️'
  ],
  gestures: [
    '👍','👎','👌','🤌','🤏','✌️','🤞','🫰','🤟','🤘','🤙','👈','👉','👆','👇','☝️',
    '✋','🤚','🖐️','🖖','👋','🫱','🫲','🫳','🫴','👏','🙌','🫶','👐','🤲','🤝','🙏',
    '✍️','💅','🤳','💪','🦵','🦶','👂','👀','🫂','❤️','🧡','💛','💚','💙','💜','🖤',
    '🤍','🤎','💔','❤️‍🔥','❤️‍🩹','❣️','💕','💞','💓','💗','💖','💘','💝','💟','♥️','💌','💋'
  ],
  party: [
    '🎉','🎊','🎈','🎂','🍰','🧁','🎁','🎀','🪅','🪆','💐','🌸','💮','🏵️','🌹','🌺',
    '🌻','🌼','🌷','🪻','🌱','🌿','☘️','🍀','🍁','☀️','🌤️','🌈','❄️','⛄','🌊','👗',
    '👚','👕','🎽','👖','🧣','🧤','🧥','🧦','👘','🩱','👟','👠','👡','👢','👒','🎩',
    '🎓','💄','💍','🎒','👜','🧳','💧','🥤','🧃','🍎','🍓','🍒','🍕','🍦','🍫','🚌',
    '🚐','🚗','🚆','✈️','📍','⏰','📅','📌','🔔','📣','📢','✅','☑️','✔️','❌','⚠️',
    'ℹ️','❓','❗'
  ]
};

export const ALLOWED_CHAT_REACTION_EMOJIS = new Set([
  ...ST_EMOJI_CATALOG.emotions,
  ...ST_EMOJI_CATALOG.dance,
  ...ST_EMOJI_CATALOG.gestures,
  ...ST_EMOJI_CATALOG.party,
  '✓'
]);

export const CLUB_STICKERS_I18N = {
  bravo: {
    icon: '🏆',
    labels: {
      en: 'BRAVO!', ru: 'БРАВО!', de: 'BRAVO!', fr: 'BRAVO !', es: '¡BRAVO!', it: 'BRAVO!',
      pl: 'BRAWO!', uk: 'БРАВО!', cs: 'BRAVO!', sk: 'BRAVO!', pt: 'BRAVO!', nl: 'BRAVO!',
      da: 'BRAVO!', sv: 'BRAVO!', nb: 'BRAVO!', fi: 'BRAVO!', et: 'BRAAVO!', lv: 'BRAVO!',
      lt: 'BRAVO!', ro: 'BRAVO!', bg: 'БРАВО!', hu: 'BRAVÓ!', el: 'ΜΠΡΑΒΟ!', hr: 'BRAVO!',
      sl: 'BRAVO!', sr: 'БРАВО!', bs: 'BRAVO!', sq: 'BRAVO!', mk: 'БРАВО!', tr: 'BRAVO!', is: 'BRAVÓ!'
    }
  },
  stage: {
    icon: '💃',
    labels: {
      en: 'TO THE STAGE!', ru: 'НА СЦЕНУ!', de: 'AUF DIE BÜHNE!', fr: 'EN SCÈNE !', es: '¡AL ESCENARIO!', it: 'IN SCENA!',
      pl: 'NA SCENĘ!', uk: 'НА СЦЕНУ!', cs: 'NA SCÉNU!', sk: 'NA SCÉNU!', pt: 'AO PALCO!', nl: 'HET PODIUM OP!',
      da: 'PÅ SCENEN!', sv: 'UPP PÅ SCEN!', nb: 'PÅ SCENEN!', fi: 'LAVALLE!', et: 'LAVALE!', lv: 'UZ SKATUVES!',
      lt: 'Į SCENĄ!', ro: 'PE SCENĂ!', bg: 'НА СЦЕНАТА!', hu: 'SZÍNPADRA!', el: 'ΣΤΗ ΣΚΗΝΗ!', hr: 'NA POZORNICU!',
      sl: 'NA ODER!', sr: 'НА СЦЕНУ!', bs: 'NA SCENU!', sq: 'NË SKENË!', mk: 'НА СЦЕНА!', tr: 'SAHNEYE!', is: 'UPP Á SVIÐ!'
    }
  },
  fire: {
    icon: '🔥',
    labels: {
      en: 'SUPER PRACTICE!', ru: 'СУПЕР ТРЕНИРОВКА!', de: 'SUPER TRAINING!', fr: 'SUPER ENTRAÎNEMENT !', es: '¡GRAN ENTRENO!', it: 'SUPER ALLENAMENTO!',
      pl: 'SUPER TRENING!', uk: 'СУПЕР ТРЕНУВАННЯ!', cs: 'SUPER TRÉNINK!', sk: 'SUPER TRÉNING!', pt: 'SUPER TREINO!', nl: 'SUPER TRAINING!',
      da: 'SUPER TRÆNING!', sv: 'SUPER TRÄNING!', nb: 'SUPER TRENING!', fi: 'HUIPPU TREENIT!', et: 'SUPER TREENING!', lv: 'SUPER TRENIŅŠ!',
      lt: 'SUPER TRENIRUOTĖ!', ro: 'SUPER ANTRENAMENT!', bg: 'СУПЕР ТРЕНИРОВКА!', hu: 'SZUPER EDZÉS!', el: 'ΣΟΥΠΕΡ ΠΡΟΠΟΝΗΣΗ!', hr: 'SUPER TRENING!',
      sl: 'SUPER TRENING!', sr: 'СУПЕР ТРЕНИНГ!', bs: 'SUPER TRENING!', sq: 'STËRVITJE SUPER!', mk: 'СУПЕР ТРЕНИНГ!', tr: 'SÜPER ANTRENMAN!', is: 'FRÁBÆR ÆFING!'
    }
  },
  bday: {
    icon: '🎂',
    labels: {
      en: 'HAPPY BIRTHDAY!', ru: 'С ДНЁМ РОЖДЕНИЯ!', de: 'ALLES GUTE!', fr: 'JOYEUX ANNIVERSAIRE !', es: '¡FELIZ CUMPLEAÑOS!', it: 'BUON COMPLEANNO!',
      pl: 'STO LAT!', uk: 'З ДНЕМ НАРОДЖЕННЯ!', cs: 'VŠECHNO NEJLEPŠÍ!', sk: 'VŠETKO NAJLEPŠIE!', pt: 'FELIZ ANIVERSÁRIO!', nl: 'GEFELICITEERD!',
      da: 'TILLYKKE!', sv: 'GRATTIS!', nb: 'GRATULERER!', fi: 'PALJON ONNEA!', et: 'PALJU ÕNNE!', lv: 'DAUDZ LAIMES!',
      lt: 'SU GIMTADIENIU!', ro: 'LA MULȚI ANI!', bg: 'ЧЕСТИТ РОЖДЕН ДЕН!', hu: 'BOLDOG SZÜLINAPOT!', el: 'ΧΡΟΝΙΑ ΠΟΛΛΑ!', hr: 'SRETAN ROĐENDAN!',
      sl: 'VSE NAJBOLJŠE!', sr: 'СРЕЋАН РОЂЕНДАН!', bs: 'SRETAN ROĐENDAN!', sq: 'GËZUAR DITËLINDJEN!', mk: 'СРЕЌЕН РОДЕНДЕН!', tr: 'İYİ Kİ DOĞDUN!', is: 'TIL HAMINGJU!'
    }
  },
  hall: {
    icon: '⏰',
    labels: {
      en: 'SEE YOU IN CLASS!', ru: 'ЖДЁМ В ЗАЛЕ!', de: 'WIR WARTEN IM SAAL!', fr: 'ON VOUS ATTEND !', es: '¡OS ESPERAMOS!', it: 'VI ASPETTIAMO!',
      pl: 'CZEKAMY NA SALI!', uk: 'ЧЕКАЄМО В ЗАЛІ!', cs: 'ČEKÁME V SÁLE!', sk: 'ČAKÁME V SÁLE!', pt: 'ESPERAMOS NA SALA!', nl: 'TOT IN DE ZAAL!',
      da: 'VI SES I SALEN!', sv: 'VI SES I SALEN!', nb: 'VI SES I SALEN!', fi: 'NÄHDÄÄN SALISSA!', et: 'OOTAME SAALIS!', lv: 'GAIDĀM ZĀLĒ!',
      lt: 'LAUKIAME SALĖJE!', ro: 'VĂ AȘTEPTĂM ÎN SALĂ!', bg: 'ЧАКАМЕ ВИ В ЗАЛАТА!', hu: 'VÁRUNK A TEREMBEN!', el: 'ΣΑΣ ΠΕΡΙΜΕΝΟΥΜΕ!', hr: 'ČEKAMO U DVORANI!',
      sl: 'ČAKAMO V DVORANI!', sr: 'ЧЕКАМО У САЛИ!', bs: 'ČEKAMO U SALI!', sq: 'JU PRESIM NË SALLË!', mk: 'ВЕ ЧЕКАМЕ ВО САЛА!', tr: 'SALONDA BEKLİYORUZ!', is: 'SJÁUMST Í SALNUM!'
    }
  },
  costumes: {
    icon: '👗',
    labels: {
      en: 'COSTUMES READY!', ru: 'КОСТЮМЫ ГОТОВЫ!', de: 'KOSTÜME BEREIT!', fr: 'COSTUMES PRÊTS !', es: '¡TRAJES LISTOS!', it: 'COSTUMI PRONTI!',
      pl: 'STROJE GOTOWE!', uk: 'КОСТЮМИ ГОТОВІ!', cs: 'KOSTÝMY PŘIPRAVENY!', sk: 'KOSTÝMY PRIPRAVENÉ!', pt: 'FIGURINOS PRONTOS!', nl: 'KOSTUUMS KLAAR!',
      da: 'KOSTUMER KLAR!', sv: 'KOSTYMER KLARA!', nb: 'KOSTYMER KLARE!', fi: 'ASUT VALMIINA!', et: 'KOSTÜÜMID VALMIS!', lv: 'TĒRPI GATAVI!',
      lt: 'KOSTIUMAI PARUOŠTI!', ro: 'COSTUMELE SUNT GATA!', bg: 'КОСТЮМИТЕ СА ГОТОВИ!', hu: 'JELMEZEK KÉSZEN!', el: 'ΚΟΣΤΟΥΜΙΑ ΕΤΟΙΜΑ!', hr: 'KOSTIMI SPREMNI!',
      sl: 'KOSTUMI PRIPRAVLJENI!', sr: 'КОСТИМИ СПРЕМНИ!', bs: 'KOSTIMI SPREMNI!', sq: 'KOSTUMET GATI!', mk: 'КОСТИМИТЕ СЕ ГОТОВИ!', tr: 'KOSTÜMLER HAZIR!', is: 'BÚNINGAR TILBÚNIR!'
    }
  },
  thanks: {
    icon: '❤️',
    labels: {
      en: 'THANK YOU!', ru: 'СПАСИБО!', de: 'DANKE SCHÖN!', fr: 'MERCI !', es: '¡GRACIAS!', it: 'GRAZIE!',
      pl: 'DZIĘKUJEMY!', uk: 'ДЯКУЄМО!', cs: 'DĚKUJEME!', sk: 'ĎAKUJEME!', pt: 'OBRIGADO!', nl: 'DANK JE WEL!',
      da: 'TUSIND TAK!', sv: 'TACK SÅ MYCKET!', nb: 'TUSEN TAKK!', fi: 'KIITOS!', et: 'AITÄH!', lv: 'PALDIES!',
      lt: 'AČIŪ!', ro: 'MULȚUMIM!', bg: 'БЛАГОДАРИМ!', hu: 'KÖSZÖNJÜK!', el: 'ΕΥΧΑΡΙΣΤΟΥΜΕ!', hr: 'HVALA!',
      sl: 'HVALA!', sr: 'ХВАЛА!', bs: 'HVALA!', sq: 'FALEMINDERIT!', mk: 'БЛАГОДАРИМЕ!', tr: 'TEŞEKKÜRLER!', is: 'TAKK FYRIR!'
    }
  },
  great: {
    icon: '👏',
    labels: {
      en: 'WELL DONE!', ru: 'МОЛОДЦЫ!', de: 'TOLL GEMACHT!', fr: 'BIEN JOUÉ !', es: '¡MUY BIEN!', it: 'BRAVISSIMI!',
      pl: 'ŚWIETNA ROBOTA!', uk: 'МОЛОДЦІ!', cs: 'SKVĚLÁ PRÁCE!', sk: 'SKVELÁ PRÁCA!', pt: 'MUITO BEM!', nl: 'GOED GEDAAN!',
      da: 'GODT KLARET!', sv: 'BRA JOBBAT!', nb: 'BRA JOBBET!', fi: 'HIENOA TYÖTÄ!', et: 'TUBLI TÖÖ!', lv: 'MALACIS!',
      lt: 'ŠAUNUOLIAI!', ro: 'FELICITĂRI!', bg: 'МОЛОДЦИ!', hu: 'SZÉP MUNKA!', el: 'ΣΥΓΧΑΡΗΤΗΡΙΑ!', hr: 'SVAKA ČAST!',
      sl: 'ODLIČNO!', sr: 'СВАКА ЧАСТ!', bs: 'SVAKA ČAST!', sq: 'TË LUMTË!', mk: 'СЕКОЈА ЧЕСТ!', tr: 'HARİKASINIZ!', is: 'VEL GERT!'
    }
  }
};

export function formatClubStickerPreview(rawText, fallbackLang = 'en') {
  const s = typeof rawText === 'string' ? rawText : '';
  if (!s.includes('[ST_STICKER:')) return s;
  const fb = normalizeAppLang(fallbackLang, 'en');
  return s.replace(/\[ST_STICKER:([a-z0-9_]+)(?::([a-z]{2,3}))?\]/g, (full, id, embLang) => {
    const item = CLUB_STICKERS_I18N[id];
    if (!item) return full;
    const lc = embLang ? normalizeAppLang(embLang, fb) : fb;
    return `${item.icon} ${item.labels[lc] || item.labels.en}`;
  });
}
