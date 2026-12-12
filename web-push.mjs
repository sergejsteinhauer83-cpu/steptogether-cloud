import {
  createCipheriv,
  createECDH,
  createPrivateKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign
} from 'node:crypto';
import { isIP } from 'node:net';

const DEFAULT_SUBJECT = 'mailto:admin@steptogether.app';
const DEDUP_RETENTION_MS = 14 * 24 * 60 * 60 * 1000;

const PUSH_COPY = {
  ru: {
    newEvent: 'Новое занятие',
    newSeries: 'Новое регулярное расписание',
    updatedEvent: 'Занятие изменено',
    cancelledEvent: 'Занятие отменено',
    restoredEvent: 'Занятие восстановлено',
    reminderSoon: 'Скоро занятие',
    paidConfirmed: 'Оплата подтверждена',
    payClaimed: 'Отмечена оплата в PayPal',
    payRejected: 'Перевод пока не поступил в PayPal',
    newPayment: 'Новое напоминание об оплате',
    attPresent: 'На занятии',
    attAbsent: 'Не на занятии',
    absenceReported: 'Пропуск занятия',
    absenceCleared: 'Будет на занятии',
    newNotice: 'Новое объявление',
    newMessage: 'Новое сообщение',
    newMedia: 'Новый материал в медиатеке',
    testTitle: 'StepTogether',
    testBody: 'Фоновые уведомления работают!'
  },
  uk: {
    newEvent: 'Нове заняття',
    newSeries: 'Новий регулярний розклад',
    updatedEvent: 'Заняття змінено',
    cancelledEvent: 'Заняття скасовано',
    restoredEvent: 'Заняття відновлено',
    reminderSoon: 'Незабаром заняття',
    paidConfirmed: 'Оплату підтверджено',
    payClaimed: 'Позначено оплату в PayPal',
    payRejected: 'Переказ поки не надійшов у PayPal',
    newPayment: 'Нове нагадування про оплату',
    attPresent: 'На занятті',
    attAbsent: 'Не на занятті',
    absenceReported: 'Пропуск заняття',
    absenceCleared: 'Буде на занятті',
    newNotice: 'Нове оголошення',
    newMessage: 'Нове повідомлення',
    newMedia: 'Новий матеріал у медіатеці',
    testTitle: 'StepTogether',
    testBody: 'Фонові сповіщення працюють!'
  },
  de: {
    newEvent: 'Neuer Termin',
    newSeries: 'Neuer wiederkehrender Plan',
    updatedEvent: 'Termin geändert',
    cancelledEvent: 'Termin abgesagt',
    restoredEvent: 'Termin wiederhergestellt',
    reminderSoon: 'Bald beginnt der Termin',
    paidConfirmed: 'Zahlung bestätigt',
    payClaimed: 'PayPal-Zahlung gemeldet',
    payRejected: 'Zahlung noch nicht bei PayPal eingegangen',
    newPayment: 'Neue Zahlungserinnerung',
    attPresent: 'Beim Training',
    attAbsent: 'Nicht anwesend',
    absenceReported: 'Abwesenheit gemeldet',
    absenceCleared: 'Nimmt doch teil',
    newNotice: 'Neue Ankündigung',
    newMessage: 'Neue Nachricht',
    newMedia: 'Neue Datei in der Mediathek',
    testTitle: 'StepTogether',
    testBody: 'Hintergrundbenachrichtigungen sind aktiv!'
  },
  en: {
    newEvent: 'New session',
    newSeries: 'New recurring schedule',
    updatedEvent: 'Session updated',
    cancelledEvent: 'Session cancelled',
    restoredEvent: 'Session restored',
    reminderSoon: 'Upcoming session',
    paidConfirmed: 'Payment confirmed',
    payClaimed: 'PayPal payment reported',
    payRejected: 'Payment not received in PayPal yet',
    newPayment: 'New payment reminder',
    attPresent: 'At session',
    attAbsent: 'Not at session',
    absenceReported: 'Absence reported',
    absenceCleared: 'Will attend',
    newNotice: 'New announcement',
    newMessage: 'New message',
    newMedia: 'New media file',
    testTitle: 'StepTogether',
    testBody: 'Background notifications are working!'
  },
  pl: {
    newEvent: 'Nowe zajęcia',
    newSeries: 'Nowy stały harmonogram',
    updatedEvent: 'Zajęcia zmienione',
    cancelledEvent: 'Zajęcia odwołane',
    restoredEvent: 'Zajęcia przywrócone',
    reminderSoon: 'Wkrótce zajęcia',
    paidConfirmed: 'Płatność potwierdzona',
    payClaimed: 'Zgłoszono wpłatę PayPal',
    payRejected: 'Wpłata nie dotarła jeszcze na PayPal',
    newPayment: 'Nowe przypomnienie o płatności',
    attPresent: 'Na zajęciach',
    attAbsent: 'Nieobecny na zajęciach',
    absenceReported: 'Zgłoszono nieobecność',
    absenceCleared: 'Będzie na zajęciach',
    newNotice: 'Nowe ogłoszenie',
    newMessage: 'Nowa wiadomość',
    newMedia: 'Nowy materiał w bibliotece',
    testTitle: 'StepTogether',
    testBody: 'Powiadomienia w tle działają!'
  },
  fr: {
    newEvent: 'Nouvelle séance',
    newSeries: 'Nouveau planning récurrent',
    updatedEvent: 'Séance modifiée',
    cancelledEvent: 'Séance annulée',
    restoredEvent: 'Séance rétablie',
    reminderSoon: 'Séance bientôt',
    paidConfirmed: 'Paiement confirmé',
    payClaimed: 'Paiement PayPal signalé',
    payRejected: 'Paiement non reçu sur PayPal',
    newPayment: 'Nouveau rappel de paiement',
    attPresent: 'Présent à la séance',
    attAbsent: 'Absent à la séance',
    absenceReported: 'Absence signalée',
    absenceCleared: 'Sera présent',
    newNotice: 'Nouvelle annonce',
    newMessage: 'Nouveau message',
    testTitle: 'StepTogether',
    testBody: 'Les notifications en arrière-plan fonctionnent !'
  },
  es: {
    newEvent: 'Nueva sesión',
    newSeries: 'Nuevo horario recurrente',
    updatedEvent: 'Sesión modificada',
    cancelledEvent: 'Sesión cancelada',
    restoredEvent: 'Sesión restablecida',
    reminderSoon: 'Sesión próxima',
    paidConfirmed: 'Pago confirmado',
    payClaimed: 'Pago por PayPal enviado',
    payRejected: 'Pago aún no recibido en PayPal',
    newPayment: 'Nuevo recordatorio de pago',
    attPresent: 'En la sesión',
    attAbsent: 'No está en la sesión',
    absenceReported: 'Ausencia avisada',
    absenceCleared: 'Asistirá a la sesión',
    newNotice: 'Nuevo aviso',
    newMessage: 'Nuevo mensaje',
    testTitle: 'StepTogether',
    testBody: '¡Las notificaciones en segundo plano funcionan!'
  },
  it: {
    newEvent: 'Nuova lezione',
    newSeries: 'Nuovo calendario ricorrente',
    updatedEvent: 'Lezione modificata',
    cancelledEvent: 'Lezione annullata',
    restoredEvent: 'Lezione ripristinata',
    reminderSoon: 'Lezione tra poco',
    paidConfirmed: 'Pagamento confermato',
    payClaimed: 'Pagamento PayPal segnalato',
    payRejected: 'Pagamento non ancora ricevuto su PayPal',
    newPayment: 'Nuovo promemoria di pagamento',
    attPresent: 'Alla lezione',
    attAbsent: 'Assente alla lezione',
    absenceReported: 'Assenza segnalata',
    absenceCleared: 'Sarà presente',
    newNotice: 'Nuovo avviso',
    newMessage: 'Nuovo messaggio',
    testTitle: 'StepTogether',
    testBody: 'Le notifiche in background funzionano!'
  }
};

export function pushText(lang, key) {
  const short = String(lang || 'en').split('-')[0].toLowerCase();
  if (QUOTA_PUSH_COPY[key]) {
    return QUOTA_PUSH_COPY[key][short] || QUOTA_PUSH_COPY[key].en;
  }
  return (PUSH_COPY[short] || PUSH_COPY.en)[key] || PUSH_COPY.en[key] || key;
}

const QUOTA_PUSH_COPY = {
  quotaCoachUnlockedTitle: {
    en: 'Coach limit expanded', ru: 'Лимит коучей расширен', de: 'Trainer-Limit erweitert', fr: 'Limite de coachs augmentée', es: 'Límite de entrenadores ampliado', it: 'Limite allenatori ampliato', pl: 'Limit trenerów zwiększony', uk: 'Ліміт коучів розширено', cs: 'Limit trenérů navýšen', sk: 'Limit trénerov navýšený', pt: 'Limite de treinadores aumentado', nl: 'Coachlimiet verhoogd', da: 'Trænergrænse udvidet', sv: 'Tränargräns utökad', nb: 'Trenergrense utvidet', fi: 'Valmentajaraja laajennettu', et: 'Treenerite limiit suurendatud', lv: 'Treneru limits palielināts', lt: 'Trenerių limitas padidintas', ro: 'Limita de antrenori extinsă', bg: 'Лимитът за треньори е разширен', hu: 'Edzői limit bővítve', el: 'Το όριο προπονητών αυξήθηκε', hr: 'Limit trenera proširen', sl: 'Omejitev trenerjev razširjena', sr: 'Лимит тренера проширен', bs: 'Limit trenera proširen', sq: 'Limiti i trajnerëve u zgjerua', mk: 'Лимитот за тренери е проширен', tr: 'Antrenör limiti artırıldı', is: 'Þjálfaramörk stækkuð'
  },
  quotaCoachUnlockedBody: {
    en: 'You can now add another coach (available slots: {0}).', ru: 'Теперь вы можете добавить ещё одного коуча (доступно коучей: {0}).', de: 'Du kannst jetzt einen weiteren Co-Trainer hinzufügen (verfügbar: {0}).', fr: 'Vous pouvez maintenant ajouter un autre coach (disponibles : {0}).', es: 'Ahora puedes añadir otro entrenador (disponibles: {0}).', it: 'Ora puoi aggiungere un altro allenatore (disponibili: {0}).', pl: 'Możesz teraz dodać kolejnego trenera (dostępne: {0}).', uk: 'Тепер ви можете додати ще одного коуча (доступно: {0}).', cs: 'Nyní můžete přidat dalšího trenéra (dostupné: {0}).', sk: 'Teraz môžete pridať ďalšieho trénera (dostupné: {0}).', pt: 'Já pode adicionar mais um treinador (disponíveis: {0}).', nl: 'Je kunt nu nog een coach toevoegen (beschikbaar: {0}).', da: 'Du kan nu tilføje endnu en træner (tilgængelige: {0}).', sv: 'Du kan nu lägga till ännu en tränare (tillgängliga: {0}).', nb: 'Du kan nå legge til en trener til (tilgjengelig: {0}).', fi: 'Voit nyt lisätä uuden valmentajan (käytettävissä: {0}).', et: 'Saad nüüd lisada veel ühe treeneri (saadaval: {0}).', lv: 'Tagad varat pievienot vēl vienu treneri (pieejami: {0}).', lt: 'Dabar galite pridėti dar vieną trenerį (galima: {0}).', ro: 'Acum poți adăuga încă un antrenor (disponibili: {0}).', bg: 'Вече можете да добавите още един треньор (налични: {0}).', hu: 'Most már hozzáadhat még egy edzőt (elérhető: {0}).', el: 'Μπορείτε τώρα να προσθέσετε άλλον έναν προπονητή (διαθέσιμοι: {0}).', hr: 'Sada možete dodati još jednog trenera (dostupno: {0}).', sl: 'Zdaj lahko dodate še enega trenerja (na voljo: {0}).', sr: 'Сада можете додати још једног тренера (доступно: {0}).', bs: 'Sada možete dodati još jednog trenera (dostupno: {0}).', sq: 'Tani mund të shtoni një trajner tjetër (të disponueshëm: {0}).', mk: 'Сега можете да додадете уште еден тренер (достапно: {0}).', tr: 'Artık bir antrenör daha ekleyebilirsiniz (kullanılabilir: {0}).', is: 'Þú getur nú bætt við öðrum þjálfara (í boði: {0}).'
  },
  quotaGroupUnlockedTitle: {
    en: 'Group limit expanded', ru: 'Лимит групп расширен', de: 'Gruppen-Limit erweitert', fr: 'Limite de groupes augmentée', es: 'Límite de grupos ampliado', it: 'Limite gruppi ampliato', pl: 'Limit grup zwiększony', uk: 'Ліміт груп розширено', cs: 'Limit skupin navýšen', sk: 'Limit skupín navýšený', pt: 'Limite de grupos aumentado', nl: 'Groepslimiet verhoogd', da: 'Gruppegrænse udvidet', sv: 'Gruppgräns utökad', nb: 'Gruppegrense utvidet', fi: 'Ryhmäraja laajennettu', et: 'Rühmade limiit suurendatud', lv: 'Grupu limits palielināts', lt: 'Grupių limitas padidintas', ro: 'Limita de grupuri extinsă', bg: 'Лимитът за групи е разширен', hu: 'Csoportlimit bővítve', el: 'Το όριο ομάδων αυξήθηκε', hr: 'Limit grupa proširen', sl: 'Omejitev skupin razširjena', sr: 'Лимит група проширен', bs: 'Limit grupa proširen', sq: 'Limiti i grupeve u zgjerua', mk: 'Лимитот за групи е проширен', tr: 'Grup limiti artırıldı', is: 'Hópamörk stækkuð'
  },
  quotaGroupUnlockedBody: {
    en: 'You can now create another group (available groups: {0}).', ru: 'Теперь вы можете создать ещё одну группу (доступно групп: {0}).', de: 'Du kannst jetzt eine weitere Gruppe erstellen (verfügbar: {0}).', fr: 'Vous pouvez maintenant créer un autre groupe (disponibles : {0}).', es: 'Ahora puedes crear otro grupo (disponibles: {0}).', it: 'Ora puoi creare un altro gruppo (disponibili: {0}).', pl: 'Możesz teraz utworzyć kolejną grupę (dostępne: {0}).', uk: 'Тепер ви можете створити ще одну групу (доступно: {0}).', cs: 'Nyní můžete vytvořit další skupinu (dostupné: {0}).', sk: 'Teraz môžete vytvoriť ďalšiu skupinu (dostupné: {0}).', pt: 'Já pode criar mais um grupo (disponíveis: {0}).', nl: 'Je kunt nu nog een groep aanmaken (beschikbaar: {0}).', da: 'Du kan nu oprette endnu en gruppe (tilgængelige: {0}).', sv: 'Du kan nu skapa ännu en grupp (tillgängliga: {0}).', nb: 'Du kan nå opprette en gruppe til (tilgjengelig: {0}).', fi: 'Voit nyt luoda uuden ryhmän (käytettävissä: {0}).', et: 'Saad nüüd luua veel ühe rühma (saadaval: {0}).', lv: 'Tagad varat izveidot vēl vienu grupu (pieejamas: {0}).', lt: 'Dabar galite sukurti dar vieną grupę (galima: {0}).', ro: 'Acum poți crea încă un grup (disponibile: {0}).', bg: 'Вече можете да създадете още една група (налични: {0}).', hu: 'Most már létrehozhat még egy csoportot (elérhető: {0}).', el: 'Μπορείτε τώρα να δημιουργήσετε άλλη μία ομάδα (διαθέσιμες: {0}).', hr: 'Sada možete izraditi još jednu grupu (dostupno: {0}).', sl: 'Zdaj lahko ustvarite še eno skupino (na voljo: {0}).', sr: 'Сада можете направити још једну групу (доступно: {0}).', bs: 'Sada možete kreirati još jednu grupu (dostupno: {0}).', sq: 'Tani mund të krijoni një grup tjetër (të disponueshme: {0}).', mk: 'Сега можете да креирате уште една група (достапно: {0}).', tr: 'Artık bir grup daha oluşturabilirsiniz (kullanılabilir: {0}).', is: 'Þú getur nú búið til annan hóp (í boði: {0}).'
  }
};

function safeJson(raw, fallback = {}) {
  try {
    return JSON.parse(raw || 'null') ?? fallback;
  } catch {
    return fallback;
  }
}

function pad32(buf) {
  if (buf.length === 32) return buf;
  if (buf.length > 32) return buf.subarray(buf.length - 32);
  return Buffer.concat([Buffer.alloc(32 - buf.length), buf]);
}

function formatDateLocal(d) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

export function initPush(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS push_config(
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS push_subscriptions(
      endpoint TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      lang TEXT NOT NULL DEFAULT 'ru',
      user_agent TEXT NOT NULL DEFAULT '',
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_push_subs_user ON push_subscriptions(user_id);
    CREATE TABLE IF NOT EXISTS push_sent_log(
      dedup_key TEXT PRIMARY KEY,
      sent_at INTEGER NOT NULL
    );
  `);
}

export function getOrCreateVapidKeys(db) {
  const existing = db.prepare('SELECT value FROM push_config WHERE key=?').get('vapid');
  if (existing) {
    const parsed = safeJson(existing.value, null);
    if (parsed?.privateJwk && parsed?.publicJwk && parsed?.publicKey) {
      return parsed;
    }
  }
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicJwk = publicKey.export({ format: 'jwk' });
  const privateJwk = privateKey.export({ format: 'jwk' });
  const uncompressed = Buffer.concat([
    Buffer.from([0x04]),
    pad32(Buffer.from(publicJwk.x, 'base64url')),
    pad32(Buffer.from(publicJwk.y, 'base64url'))
  ]);
  const bundle = {
    publicKey: uncompressed.toString('base64url'),
    publicJwk,
    privateJwk
  };
  db.prepare(
    'INSERT INTO push_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value'
  ).run('vapid', JSON.stringify(bundle));
  return bundle;
}

export function isSafePushEndpoint(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim() || rawUrl.length > 2000) return false;
  let url;
  try {
    url = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' || url.username || url.password || !url.hostname) return false;
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return false;
  const ipVer = isIP(host);
  if (ipVer === 4) {
    const parts = host.split('.').map(Number);
    if (parts[0] === 0 || parts[0] === 10 || parts[0] === 127) return false;
    if (parts[0] === 169 && parts[1] === 254) return false;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return false;
    if (parts[0] === 192 && parts[1] === 168) return false;
  } else if (ipVer === 6) {
    if (host === '::' || host === '::1' || host.startsWith('fc') || host.startsWith('fd') || host.startsWith('fe80')) {
      return false;
    }
  }
  return true;
}

export function encryptPushPayload(plaintext, uaPublicB64u, authB64u) {
  const uaPublicBytes = Buffer.from(String(uaPublicB64u || ''), 'base64url');
  const authSecret = Buffer.from(String(authB64u || ''), 'base64url');
  if (uaPublicBytes.length !== 65 || uaPublicBytes[0] !== 0x04) {
    throw Object.assign(new Error('invalid_push_key'), { status: 400 });
  }
  if (authSecret.length !== 16) {
    throw Object.assign(new Error('invalid_push_auth'), { status: 400 });
  }
  const ecdh = createECDH('prime256v1');
  ecdh.generateKeys();
  const asPublicBytes = ecdh.getPublicKey();
  const ecdhSecret = ecdh.computeSecret(uaPublicBytes);

  const salt = randomBytes(16);
  const prkInfo = Buffer.concat([Buffer.from('WebPush: info\0'), uaPublicBytes, asPublicBytes]);
  const ikm = Buffer.from(hkdfSync('sha256', ecdhSecret, authSecret, prkInfo, 32));
  const cek = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 16));
  const nonce = Buffer.from(hkdfSync('sha256', ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 12));

  const bodyBytes = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
  const padded = Buffer.concat([bodyBytes, Buffer.from([0x02])]);
  const cipher = createCipheriv('aes-128-gcm', cek, nonce);
  const encrypted = Buffer.concat([cipher.update(padded), cipher.final()]);
  const tag = cipher.getAuthTag();

  const rs = Buffer.alloc(4);
  rs.writeUInt32BE(4096, 0);
  const header = Buffer.concat([salt, rs, Buffer.from([asPublicBytes.length]), asPublicBytes]);
  return Buffer.concat([header, encrypted, tag]);
}

export function buildVapidAuthHeader(endpoint, vapidKeys, subject = DEFAULT_SUBJECT) {
  const origin = new URL(endpoint).origin;
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const headerB64 = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'ES256' })).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify({ aud: origin, exp, sub: subject })).toString('base64url');
  const signingInput = `${headerB64}.${payloadB64}`;
  const privateKeyObj = createPrivateKey({ key: vapidKeys.privateJwk, format: 'jwk' });
  const sig = sign('sha256', Buffer.from(signingInput), {
    key: privateKeyObj,
    dsaEncoding: 'ieee-p1363'
  }).toString('base64url');
  return `vapid t=${signingInput}.${sig}, k=${vapidKeys.publicKey}`;
}

export function createPushService(db, { sender, subject = DEFAULT_SUBJECT } = {}) {
  const vapidKeys = getOrCreateVapidKeys(db);
  let timer = null;
  let sweepInFlight = false;

  const getGroupMemberUserIds = (groupId) => {
    if (!groupId) return [];
    const owner = db.prepare('SELECT owner_id FROM groups WHERE id=?').get(groupId)?.owner_id;
    const rows = db.prepare('SELECT DISTINCT user_id FROM memberships WHERE group_id=?').all(groupId);
    const ids = new Set();
    if (owner) ids.add(owner);
    for (const r of rows) {
      if (r.user_id) ids.add(r.user_id);
    }
    return [...ids];
  };

  async function deliverOne(sub, payloadObj) {
    if (!payloadObj) return false;
    const rawPayload = JSON.stringify(payloadObj);
    const encrypted = encryptPushPayload(rawPayload, sub.p256dh, sub.auth);
    const authorization = buildVapidAuthHeader(sub.endpoint, vapidKeys, subject);
    const headers = {
      Authorization: authorization,
      'Content-Type': 'application/octet-stream',
      'Content-Encoding': 'aes128gcm',
      TTL: '86400',
      Urgency: 'high'
    };

    try {
      const response = sender
        ? await sender(sub.endpoint, {
            method: 'POST',
            headers,
            body: encrypted,
            payload: payloadObj,
            subscription: sub
          })
        : await fetch(sub.endpoint, {
            method: 'POST',
            headers,
            body: encrypted,
            signal: AbortSignal.timeout(10000)
          });

      const status = Number(response?.status ?? (response?.ok ? 201 : 500));
      if (status === 404 || status === 410) {
        try {
          db.prepare('DELETE FROM push_subscriptions WHERE endpoint=?').run(sub.endpoint);
        } catch {}
        return false;
      }
      return status >= 200 && status < 300;
    } catch {
      return false;
    }
  }

  async function sendToUsers(userIds, buildPayloadForLang) {
    const uniqueIds = [...new Set((userIds || []).filter(Boolean))];
    if (!uniqueIds.length) return { sent: 0, failed: 0 };
    const placeholders = uniqueIds.map(() => '?').join(',');
    const subs = db
      .prepare(`SELECT endpoint,user_id,p256dh,auth,lang FROM push_subscriptions WHERE user_id IN (${placeholders})`)
      .all(...uniqueIds);
    if (!subs.length) return { sent: 0, failed: 0 };

    const results = await Promise.all(
      subs.map((sub) => {
        const payload = typeof buildPayloadForLang === 'function'
          ? buildPayloadForLang(sub.lang || 'ru', sub)
          : buildPayloadForLang;
        return deliverOne(sub, payload);
      })
    );
    let sent = 0;
    let failed = 0;
    for (const ok of results) {
      if (ok) sent++;
      else failed++;
    }
    return { sent, failed };
  }

  async function notifyGroup(groupId, excludeUserId, buildPayloadForLang) {
    const userIds = getGroupMemberUserIds(groupId).filter((uid) => uid !== excludeUserId);
    if (!userIds.length) return { sent: 0, failed: 0 };
    return sendToUsers(userIds, buildPayloadForLang);
  }

  async function runReminderSweep(nowMs = Date.now()) {
    if (sweepInFlight) return { sent: 0, failed: 0 };
    sweepInFlight = true;
    try {
      const subs = db.prepare('SELECT DISTINCT user_id FROM push_subscriptions').all();
      if (!subs.length) return { sent: 0, failed: 0 };

      const fromDate = formatDateLocal(new Date(nowMs - 24 * 3600 * 1000));
      const toDate = formatDateLocal(new Date(nowMs + 8 * 24 * 3600 * 1000));
      const events = db
        .prepare('SELECT * FROM events WHERE date>=? AND date<=? ORDER BY date,start')
        .all(fromDate, toDate);
      if (!events.length) return { sent: 0, failed: 0 };

      const subscribedSet = new Set(subs.map((r) => r.user_id));
      const groupNames = new Map(db.prepare('SELECT id,name FROM groups').all().map((g) => [g.id, g.name]));
      const prefsCache = new Map();
      const getLeadMinutes = (uid) => {
        if (prefsCache.has(uid)) return prefsCache.get(uid);
        const raw = db.prepare('SELECT value FROM preferences WHERE user_id=?').get(uid)?.value;
        const parsed = safeJson(raw, {});
        const validLead = (n) => Number.isInteger(n) && n >= 1 && n <= 10080;
        const leads = Array.isArray(parsed?.reminderSettings?.leadMinutes)
          ? [...new Set(parsed.reminderSettings.leadMinutes.map((x) => Math.trunc(Number(x))).filter(validLead))].sort((a, b) => a - b)
          : [60, 1440];
        prefsCache.set(uid, leads);
        return leads;
      };

      const seenCheck = db.prepare('SELECT 1 FROM push_sent_log WHERE dedup_key=?');
      const seenInsert = db.prepare('INSERT OR IGNORE INTO push_sent_log(dedup_key,sent_at) VALUES(?,?)');

      let totalSent = 0;
      let totalFailed = 0;
      for (const ev of events) {
        const det = safeJson(ev.details, {});
        if (det.cancelled === true) continue;
        const [y, m, d] = String(ev.date || '').split('-').map(Number);
        const [hh, mm] = String(ev.start || '').split(':').map(Number);
        if (!y || !m || !d || !Number.isInteger(hh) || !Number.isInteger(mm)) continue;
        const startMs = new Date(y, m - 1, d, hh, mm, 0, 0).getTime();
        const diffMin = (startMs - nowMs) / 60000;
        if (!(diffMin > 0 && diffMin <= 10080)) continue;

        const targets = getGroupMemberUserIds(ev.group_id).filter((uid) => subscribedSet.has(uid));
        for (const uid of targets) {
          const leads = getLeadMinutes(uid);
          const matched = leads.find((lead) => diffMin <= lead);
          if (!matched) continue;
          const dedupKey = `lead:${uid}:${ev.id}:${ev.date}_${ev.start}:${matched}`;
          if (seenCheck.get(dedupKey)) continue;
          seenInsert.run(dedupKey, nowMs);
          const gName = groupNames.get(ev.group_id) || '';
          const res = await sendToUsers([uid], (lang) => ({
            title: `⏰ ${pushText(lang, 'reminderSoon')}${gName ? ' · ' + gName : ''}`,
            body: `${ev.title} · ${ev.date} ${ev.start}`,
            url: '/app/',
            tag: `rem-${ev.id}-${matched}`
          }));
          totalSent += res.sent;
          totalFailed += res.failed;
        }
      }

      try {
        db.prepare('DELETE FROM push_sent_log WHERE sent_at<?').run(nowMs - DEDUP_RETENTION_MS);
      } catch {}
      return { sent: totalSent, failed: totalFailed };
    } finally {
      sweepInFlight = false;
    }
  }

  return {
    getPublicKey() {
      return vapidKeys.publicKey;
    },
    subscriptionCount(userId) {
      if (!userId) return 0;
      return Number(db.prepare('SELECT COUNT(*) as c FROM push_subscriptions WHERE user_id=?').get(userId)?.c || 0);
    },
    saveSubscription(userId, sub) {
      if (!userId || !sub || !isSafePushEndpoint(sub.endpoint)) {
        throw Object.assign(new Error('invalid_push_subscription'), { status: 400 });
      }
      const p256dh = typeof sub.keys?.p256dh === 'string' ? sub.keys.p256dh.trim() : '';
      const auth = typeof sub.keys?.auth === 'string' ? sub.keys.auth.trim() : '';
      const pkBytes = Buffer.from(p256dh, 'base64url');
      const authBytes = Buffer.from(auth, 'base64url');
      if (pkBytes.length !== 65 || pkBytes[0] !== 0x04 || authBytes.length !== 16) {
        throw Object.assign(new Error('invalid_push_keys'), { status: 400 });
      }
      const lang = typeof sub.lang === 'string' && sub.lang.trim() ? sub.lang.trim().slice(0, 12) : 'ru';
      const ua = typeof sub.userAgent === 'string' ? sub.userAgent.trim().slice(0, 200) : '';
      db.prepare(
        `INSERT INTO push_subscriptions(endpoint,user_id,p256dh,auth,lang,user_agent,updated_at)
         VALUES(?,?,?,?,?,?,?)
         ON CONFLICT(endpoint) DO UPDATE SET
           user_id=excluded.user_id,
           p256dh=excluded.p256dh,
           auth=excluded.auth,
           lang=excluded.lang,
           user_agent=excluded.user_agent,
           updated_at=excluded.updated_at`
      ).run(sub.endpoint.trim(), userId, p256dh, auth, lang, ua, Date.now());
    },
    removeSubscription(userId, { endpoint, all } = {}) {
      if (!userId) return;
      if (all) {
        db.prepare('DELETE FROM push_subscriptions WHERE user_id=?').run(userId);
      } else if (typeof endpoint === 'string' && endpoint.trim()) {
        db.prepare('DELETE FROM push_subscriptions WHERE user_id=? AND endpoint=?').run(userId, endpoint.trim());
      }
    },
    sendToUsers,
    notifyGroup,
    getGroupMemberUserIds,
    runReminderSweep,
    startScheduler() {
      if (timer) return;
      timer = setInterval(() => {
        runReminderSweep().catch(() => {});
      }, 60000);
      if (typeof timer.unref === 'function') timer.unref();
    },
    stopScheduler() {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    }
  };
}
