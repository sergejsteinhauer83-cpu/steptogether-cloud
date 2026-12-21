import { getSetting, setSetting } from './supabase-sync.mjs';

// Carefully curated severe profanity & vulgarity lexicon across all 31 supported European languages.
// Cross-language false positives (e.g. German "hell"/"dick"/"fahrt", Swedish/Danish "slut"/"fart", Romanian "cum", Spanish "con") are strictly excluded.
const MULTILINGUAL_BAD_WORDS_31 = [
  // EN
  'fuck', 'fucking', 'fucker', 'fucked', 'motherfucker', 'motherfucking', 'shit', 'bullshit',
  'bitch', 'bitches', 'asshole', 'arsehole', 'cunt', 'whore', 'nigger', 'nigga', 'faggot',
  'wanker', 'twat', 'blowjob', 'cocksucker', 'dickhead', 'shithead',
  // DE
  'fick', 'ficken', 'ficker', 'gefickt', 'arschloch', 'arschlöcher', 'hurensohn', 'fotze',
  'wichser', 'schlampe', 'drecksau', 'missgeburt', 'schwuchtel', 'hurentochter',
  // RU
  'блять', 'блядь', 'бляди', 'блядина', 'блядский', 'блядство', 'сука', 'сучка', 'суки',
  'хуй', 'хуя', 'хуе', 'хуё', 'хуем', 'хуи', 'нахуй', 'похуй', 'нехуй', 'охуел', 'ахуел',
  'охуеть', 'ахуеть', 'хуйня', 'хуесос', 'хуйло', 'пизда', 'пизде', 'пизду', 'пиздец',
  'пиздеть', 'пиздабол', 'пиздюк', 'пиздатый', 'ебать', 'ебал', 'ебала', 'ебали', 'ебаный',
  'ёбаный', 'ебанутый', 'ёбнутый', 'еблан', 'ебало', 'уёбок', 'уебок', 'ублюдок', 'долбоёб',
  'долбоеб', 'гандон', 'гондон', 'мудак', 'мудила', 'мудаки', 'пидор', 'пидорас', 'пидарас',
  'педик', 'шлюха', 'шалава', 'залупа', 'дрочить', 'манда', 'спиздить', 'выебать', 'заебал',
  // UK
  'курва', 'лайно', 'пізда', 'піздець', 'хуйовий', 'їбати', 'єбати', 'виродок', 'шльондра', 'довбойоб',
  // BG / MK / SR (Cyrillic)
  'путка', 'пичка', 'педераст', 'педал', 'курац', 'јебем', 'јебати', 'курвиште', 'гомно',
  'шибаняк', 'копеле', 'ебати', 'курва', 'пичкин', 'шупак', 'дркаџија',
  // PL
  'kurwa', 'kurwy', 'jebać', 'jebac', 'jebany', 'jebana', 'pierdolić', 'pierdolic',
  'spierdalaj', 'wypierdalaj', 'chuj', 'chuja', 'skurwysyn', 'skurwiel', 'dziwka', 'pizda', 'cipka',
  // CS / SK
  'kurva', 'kokot', 'piča', 'píča', 'čurák', 'čůrák', 'jebat', 'jebať', 'zmrd', 'mrdat',
  'hovno', 'děvka', 'vyjebat', 'zkurvysyn', 'hajzl',
  // FR
  'putain', 'salope', 'connard', 'connasse', 'enculé', 'encule', 'enculer', 'niquer',
  'pétasse', 'petasse', 'batard', 'bâtard', 'filsdepute',
  // ES
  'puta', 'hijoputa', 'hijodeputa', 'cabrón', 'cabron', 'gilipollas', 'maricón', 'maricon',
  'coño', 'cono', 'pendejo', 'mierda', 'chingar', 'mamón', 'pinche', 'culero',
  // IT
  'cazzo', 'stronzo', 'stronza', 'vaffanculo', 'fanculo', 'puttana', 'troia', 'merda',
  'minchia', 'coglione', 'coglioni', 'figlio di puttana',
  // PT
  'caralho', 'foder', 'foda-se', 'fodase', 'putaria', 'cabrão', 'cabrao', 'boceta',
  'arrombado', 'filhodaputa', 'porra', 'punheta',
  // NL
  'klootzak', 'kankerhoer', 'kutwijf', 'tyfushond', 'hoerenzoon', 'neuken', 'optyfen', 'godverdomme',
  // DA / SV / NB / IS
  'fitta', 'hora', 'jävla', 'bögjävel', 'kukhuve', 'fitte', 'drittsekk', 'hestkuk', 'kødd',
  'kælling', 'luder', 'røvhul', 'fáviti', 'melludólgur', 'drusla',
  // FI / ET
  'vittu', 'perkele', 'huora', 'kusipää', 'mulkku', 'persereikä',
  'türa', 'vitt', 'lits', 'munn', 'sitapea',
  // LV / LT
  'mauka', 'pimpis', 'dirsā', 'kuce', 'pidars',
  'kalė', 'bybys', 'šūdas', 'sudas', 'kekšė', 'pizė', 'subinė',
  // RO
  'pizdă', 'muie', 'căcat', 'curvă', 'bulangiu', 'futuți', 'fututi',
  // HU
  'bazdmeg', 'bazmeg', 'geci', 'fasz', 'faszfej', 'picsa', 'ribanc', 'köcsög', 'szarházi',
  // EL
  'μαλάκας', 'μαλακας', 'μαλάκα', 'γαμώ', 'γαμω', 'πουτάνα', 'πουτανα', 'μουνί', 'μουνι',
  'καριόλα', 'πούστης', 'σκατά', 'σκατα',
  // HR / SL / BS
  'jebem', 'jebati', 'kurac', 'pička', 'picka', 'pederčina', 'govno', 'prasica', 'fukati', 'šupak', 'supak',
  // SQ
  'robqir', 'kurvë', 'kurve', 'lavire', 'pidh', 'bythqir', 'qifsha',
  // TR
  'orospu', 'sikik', 'sikmek', 'siktir', 'yarrak', 'götveren', 'kahpe', 'ibne', 'amcık', 'piç'
];

const LATIN_TO_CYRILLIC_LOOKALIKES = {
  a: 'а',
  c: 'с',
  e: 'е',
  k: 'к',
  m: 'м',
  o: 'о',
  p: 'р',
  t: 'т',
  x: 'х',
  y: 'у',
  u: 'и',
  b: 'в',
  h: 'н'
};

function collapseElongatedLetters(word) {
  // Collapse 3+ identical consecutive letters into 1 (e.g. "fuuuuck" -> "fuck", "сууукааа" -> "сука")
  // while keeping normal double letters when 2, and also generating a fully deduplicated candidate
  return word.replace(/(\p{L})\1{2,}/gu, '$1');
}

function normalizeMixedCyrillicToken(token) {
  if (!/[\u0400-\u04FF]/.test(token)) return token;
  let out = '';
  for (const ch of token) {
    out += LATIN_TO_CYRILLIC_LOOKALIKES[ch] || ch;
  }
  return out;
}

function normalizeInputForProfanity(rawText) {
  let s = String(rawText || '')
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[\u200b-\u200f\u2060\ufeff\u00ad]/g, '');

  // Join obfuscated single-letter spaced/dotted profanity like "f.u.c.k", "б*л*я*т*ь", "s_h_i_t"
  s = s.replace(/(?<![\p{L}\p{N}])(\p{L})(?:[.*_\-~`'"|\\/]+(\p{L})){2,}(?![\p{L}\p{N}])/gu, (m) =>
    m.replace(/[.*_\-~`'"|\\/]+/g, '')
  );
  return s;
}

const BASE_SINGLE_WORDS = new Set();
const BASE_PHRASES = [];
for (const w of MULTILINGUAL_BAD_WORDS_31) {
  const clean = w.normalize('NFKC').toLowerCase().trim();
  if (!clean) continue;
  if (clean.includes(' ')) BASE_PHRASES.push(clean);
  else {
    BASE_SINGLE_WORDS.add(clean);
    BASE_SINGLE_WORDS.add(clean.replace(/ё/g, 'е'));
  }
}

let cachedCustomRaw = null;
let cachedCustomWords = new Set();
let cachedCustomPhrases = [];

function getCustomRuleSets(customRaw) {
  if (customRaw === cachedCustomRaw) {
    return { words: cachedCustomWords, phrases: cachedCustomPhrases };
  }
  const words = new Set();
  const phrases = [];
  const parts = String(customRaw || '')
    .split(/[,;\n\r|]+/)
    .map((x) => x.normalize('NFKC').toLowerCase().trim())
    .filter((x) => x.length >= 2 && x.length <= 80);

  for (const item of parts) {
    if (item.includes(' ')) phrases.push(item);
    else {
      words.add(item);
      words.add(item.replace(/ё/g, 'е'));
    }
  }
  cachedCustomRaw = customRaw;
  cachedCustomWords = words;
  cachedCustomPhrases = phrases;
  return { words, phrases };
}

export function ensureProfanityFilterDefaults(db) {
  db.prepare("INSERT OR IGNORE INTO platform_settings(key, value) VALUES ('profanity_filter_enabled', '1')").run();
  db.prepare("INSERT OR IGNORE INTO platform_settings(key, value) VALUES ('profanity_custom_words', '')").run();
}

export function getProfanityFilterConfig(db) {
  const enabled = getSetting(db, 'profanity_filter_enabled', '1') !== '0';
  const customWords = String(getSetting(db, 'profanity_custom_words', '') || '').trim().slice(0, 4000);
  return {
    enabled,
    customWords,
    builtInLanguagesCount: 31,
    builtInWordsCount: MULTILINGUAL_BAD_WORDS_31.length
  };
}

export function saveProfanityFilterConfig(db, { enabled, customWords } = {}) {
  if (enabled !== undefined) {
    const en = enabled === true || enabled === '1' || enabled === 1;
    setSetting(db, 'profanity_filter_enabled', en ? '1' : '0');
  }
  if (customWords !== undefined) {
    const cleaned = String(customWords || '').trim().replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').slice(0, 4000);
    setSetting(db, 'profanity_custom_words', cleaned);
  }
  return getProfanityFilterConfig(db);
}

export function containsProfanityText(rawText, { customWords = '' } = {}) {
  if (!rawText || typeof rawText !== 'string') return false;
  const norm = normalizeInputForProfanity(rawText);
  if (!norm) return false;

  const custom = getCustomRuleSets(customWords);
  for (const ph of BASE_PHRASES) {
    if (norm.includes(ph)) return true;
  }
  for (const ph of custom.phrases) {
    if (norm.includes(ph)) return true;
  }

  const tokens = norm.match(/[\p{L}\p{N}-]+/gu);
  if (!tokens) return false;

  for (const rawTok of tokens) {
    const candidates = new Set();
    const baseTok = normalizeMixedCyrillicToken(rawTok);
    const collapsed = collapseElongatedLetters(baseTok);
    const dedupAll = baseTok.replace(/(\p{L})\1+/gu, '$1');

    for (const c of [rawTok, baseTok, collapsed, dedupAll]) {
      if (!c) continue;
      candidates.add(c);
      candidates.add(c.replace(/ё/g, 'е'));
    }

    for (const cand of candidates) {
      if (BASE_SINGLE_WORDS.has(cand) || custom.words.has(cand)) {
        return true;
      }
    }
  }
  return false;
}

export function assertCleanChatText(db, ...texts) {
  const cfg = getProfanityFilterConfig(db);
  if (!cfg.enabled) return;
  for (const item of texts) {
    if (Array.isArray(item)) {
      for (const sub of item) {
        if (typeof sub === 'string' && containsProfanityText(sub, { customWords: cfg.customWords })) {
          const err = new Error('profanity_blocked');
          err.status = 400;
          err.code = 'profanity_blocked';
          throw err;
        }
      }
    } else if (typeof item === 'string' && containsProfanityText(item, { customWords: cfg.customWords })) {
      const err = new Error('profanity_blocked');
      err.status = 400;
      err.code = 'profanity_blocked';
      throw err;
    }
  }
}
