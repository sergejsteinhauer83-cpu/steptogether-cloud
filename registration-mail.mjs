import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const maxAttempts = 3;
const dailyLimit = 25;
const retryDelay = 300;
const addressPattern = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;

export const RESET_MAIL_COPY = {
  en: ['StepTogether — Password reset', 'Hello {0},', 'To set a new password in StepTogether, tap the button or open your personal link below (valid for 30 minutes):', 'Set new password', 'If you did not request a password reset, simply ignore this email.'],
  ru: ['StepTogether — Восстановление пароля', 'Здравствуйте, {0}!', 'Чтобы задать новый пароль в StepTogether, нажмите на кнопку или откройте личную ссылку ниже (действует 30 минут):', 'Задать новый пароль', 'Если вы не запрашивали сброс пароля, просто проигнорируйте это письмо.'],
  de: ['StepTogether — Passwort zurücksetzen', 'Hallo {0},', 'Um ein neues Passwort in StepTogether festzulegen, tippe auf den Button oder öffne deinen persönlichen Link (30 Minuten gültig):', 'Neues Passwort festlegen', 'Falls du kein neues Passwort angefordert hast, kannst du diese E-Mail einfach ignorieren.'],
  fr: ['StepTogether — Réinitialisation du mot de passe', 'Bonjour {0},', 'Pour définir un nouveau mot de passe dans StepTogether, appuyez sur le bouton ou ouvrez votre lien personnel ci-dessous (valable 30 minutes) :', 'Nouveau mot de passe', 'Si vous n’avez pas demandé cette réinitialisation, ignorez simplement cet e-mail.'],
  es: ['StepTogether — Restablecer contraseña', 'Hola {0}:', 'Para establecer una nueva contraseña en StepTogether, pulsa el botón o abre tu enlace personal (válido durante 30 minutos):', 'Crear nueva contraseña', 'Si no solicitaste restablecer tu contraseña, simplemente ignora este correo.'],
  it: ['StepTogether — Reimpostazione password', 'Ciao {0},', 'Per impostare una nuova password in StepTogether, tocca il pulsante o apri il tuo link personale qui sotto (valido per 30 minuti):', 'Imposta nuova password', 'Se non hai richiesto il ripristino della password, ignora semplicemente questa email.'],
  pl: ['StepTogether — Resetowanie hasła', 'Cześć {0},', 'Aby ustawić nowe hasło w StepTogether, kliknij przycisk lub otwórz swój osobisty link poniżej (ważny przez 30 minut):', 'Ustaw nowe hasło', 'Jeśli nie prosiłeś(-aś) o reset hasła, po prostu zignoruj tę wiadomość.'],
  uk: ['StepTogether — Відновлення пароля', 'Вітаємо, {0}!', 'Щоб задати новий пароль у StepTogether, натисніть кнопку або відкрийте особисте посилання нижче (діє 30 хвилин):', 'Задати новий пароль', 'Якщо ви не запитували скидання пароля, просто проігноруйте цей лист.'],
  cs: ['StepTogether — Obnovení hesla', 'Dobrý den, {0},', 'Pro nastavení nového hesla ve StepTogether klepněte na tlačítko nebo otevřete svůj osobní odkaz níže (platí 30 minut):', 'Nastavit nové heslo', 'Pokud jste o obnovení hesla nežádali, tento e-mail jednoduše ignorujte.'],
  sk: ['StepTogether — Obnovenie hesla', 'Dobrý deň, {0},', 'Ak si chcete nastaviť nové heslo v StepTogether, ťuknite na tlačidlo alebo otvorte svoj osobný odkaz nižšie (platí 30 minút):', 'Nastaviť nové heslo', 'Ak ste o obnovenie hesla nežiadali, tento e-mail jednoducho ignorujte.'],
  pt: ['StepTogether — Redefinir palavra-passe', 'Olá {0},', 'Para definir uma nova palavra-passe no StepTogether, toque no botão ou abra a sua ligação pessoal abaixo (válida por 30 minutos):', 'Definir nova palavra-passe', 'Se não pediu a reposição da palavra-passe, ignore simplesmente este e-mail.'],
  nl: ['StepTogether — Wachtwoord herstellen', 'Hallo {0},', 'Om een nieuw wachtwoord in StepTogether in te stellen, tik je op de knop of open je je persoonlijke link hieronder (30 minuten geldig):', 'Nieuw wachtwoord instellen', 'Als je geen nieuw wachtwoord hebt aangevraagd, kun je deze e-mail gewoon negeren.'],
  da: ['StepTogether — Nulstil adgangskode', 'Hej {0},', 'For at vælge en ny adgangskode i StepTogether skal du trykke på knappen eller åbne dit personlige link nedenfor (gyldigt i 30 minutter):', 'Vælg ny adgangskode', 'Hvis du ikke har bedt om at nulstille din adgangskode, kan du blot ignorere denne e-mail.'],
  sv: ['StepTogether — Återställ lösenord', 'Hej {0},', 'För att välja ett nytt lösenord i StepTogether, tryck på knappen eller öppna din personliga länk nedan (giltig i 30 minuter):', 'Välj nytt lösenord', 'Om du inte har begärt återställning av lösenordet kan du ignorera det här mejlet.'],
  nb: ['StepTogether — Tilbakestill passord', 'Hei {0},', 'For å velge et nytt passord i StepTogether, trykk på knappen eller åpne din personlige lenke nedenfor (gyldig i 30 minutter):', 'Velg nytt passord', 'Hvis du ikke ba om å tilbakestille passordet, kan du bare se bort fra denne e-posten.'],
  fi: ['StepTogether — Salasanan palautus', 'Hei {0},', 'Aseta uusi salasana StepTogetheriin napauttamalla painiketta tai avaamalla alla oleva henkilökohtainen linkki (voimassa 30 minuuttia):', 'Aseta uusi salasana', 'Jos et pyytänyt salasanan vaihtoa, voit jättää tämän viestin huomiotta.'],
  et: ['StepTogether — Parooli lähtestamine', 'Tere, {0}!', 'Uue parooli määramiseks StepTogetheris puuduta nuppu või ava allolev isiklik link (kehtib 30 minutit):', 'Määra uus parool', 'Kui sa ei tellinud parooli lähtestamist, eira lihtsalt seda kirja.'],
  lv: ['StepTogether — Paroles atjaunošana', 'Sveiki, {0}!', 'Lai iestatītu jaunu paroli lietotnē StepTogether, nospiediet pogu vai atveriet savu personīgo saiti zemāk (derīga 30 minūtes):', 'Iestatīt jaunu paroli', 'Ja neesat pieprasījis paroles maiņu, vienkārši ignorējiet šo vēstuli.'],
  lt: ['StepTogether — Slaptažodžio atkūrimas', 'Sveiki, {0}!', 'Norėdami nustatyti naują StepTogether slaptažodį, paspauskite mygtuką arba atidarykite savo asmeninę nuorodą žemiau (galioja 30 minučių):', 'Nustatyti naują slaptažodį', 'Jei neprašėte pakeisti slaptažodžio, tiesiog nepaisykite šio laiško.'],
  ro: ['StepTogether — Resetare parolă', 'Bună, {0}!', 'Pentru a seta o parolă nouă în StepTogether, apasă butonul sau deschide linkul personal de mai jos (valabil 30 de minute):', 'Setează parola nouă', 'Dacă nu ai solicitat resetarea parolei, ignoră acest e-mail.'],
  bg: ['StepTogether — Възстановяване на парола', 'Здравейте, {0}!', 'За да зададете нова парола в StepTogether, натиснете бутона или отворете личната връзка по-долу (валидна 30 минути):', 'Задай нова парола', 'Ако не сте заявявали смяна на паролата, просто игнорирайте този имейл.'],
  hu: ['StepTogether — Jelszó visszaállítása', 'Kedves {0}!', 'Új StepTogether-jelszó beállításához érintsd meg a gombot, vagy nyisd meg az alábbi személyes hivatkozást (30 percig érvényes):', 'Új jelszó beállítása', 'Ha nem kértél jelszó-visszaállítást, hagyd figyelmen kívül ezt az üzenetet.'],
  el: ['StepTogether — Επαναφορά κωδικού', 'Γεια σας {0},', 'Για να ορίσετε νέο κωδικό στο StepTogether, πατήστε το κουμπί ή ανοίξτε τον προσωπικό σας σύνδεσμο παρακάτω (ισχύει για 30 λεπτά):', 'Ορισμός νέου κωδικού', 'Αν δεν ζητήσατε επαναφορά κωδικού, αγνοήστε αυτό το email.'],
  hr: ['StepTogether — Obnova lozinke', 'Pozdrav {0},', 'Za postavljanje nove lozinke u StepTogetheru dodirnite gumb ili otvorite svoju osobnu poveznicu u nastavku (vrijedi 30 minuta):', 'Postavi novu lozinku', 'Ako niste zatražili promjenu lozinke, slobodno zanemarite ovu poruku.'],
  sl: ['StepTogether — Ponastavitev gesla', 'Pozdravljeni, {0},', 'Če želite nastaviti novo geslo v StepTogether, tapnite gumb ali odprite spodnjo osebno povezavo (velja 30 minut):', 'Nastavi novo geslo', 'Če niste zahtevali ponastavitve gesla, to sporočilo preprosto prezrite.'],
  sr: ['StepTogether — Ресетовање лозинке', 'Здраво {0},', 'Да бисте поставили нову лозинку у StepTogether, притисните дугме или отворите своју личну везу испод (важи 30 минута):', 'Постави нову лозинку', 'Ако нисте затражили промену лозинке, слободно занемарите ову поруку.'],
  bs: ['StepTogether — Resetovanje lozinke', 'Pozdrav {0},', 'Za postavljanje nove lozinke u StepTogether dodirnite dugme ili otvorite svoj lični link ispod (važi 30 minuta):', 'Postavi novu lozinku', 'Ako niste zatražili promjenu lozinke, slobodno zanemarite ovu poruku.'],
  sq: ['StepTogether — Rivendosja e fjalëkalimit', 'Përshëndetje {0},', 'Për të vendosur një fjalëkalim të ri në StepTogether, prekni butonin ose hapni lidhjen tuaj personale më poshtë (e vlefshme për 30 minuta):', 'Vendos fjalëkalim të ri', 'Nëse nuk keni kërkuar rivendosjen e fjalëkalimit, thjesht injorojeni këtë email.'],
  mk: ['StepTogether — Ресетирање лозинка', 'Здраво {0},', 'За да поставите нова лозинка во StepTogether, притиснете го копчето или отворете ја личната врска подолу (важи 30 минути):', 'Постави нова лозинка', 'Ако не побаравте ресетирање на лозинката, едноставно игнорирајте ја оваа порака.'],
  tr: ['StepTogether — Şifre sıfırlama', 'Merhaba {0},', 'StepTogether’da yeni bir şifre belirlemek için aşağıdaki düğmeye dokunun veya kişisel bağlantınızı açın (30 dakika geçerlidir):', 'Yeni şifre belirle', 'Şifre sıfırlama talebinde bulunmadıysanız bu e-postayı dikkate almayın.'],
  is: ['StepTogether — Endurstilla lykilorð', 'Halló {0},', 'Til að velja nýtt lykilorð í StepTogether skaltu ýta á hnappinn eða opna persónulega hlekkinn hér að neðan (gildir í 30 mínútur):', 'Velja nýtt lykilorð', 'Ef þú baðst ekki um endurstillingu lykilorðs geturðu hunsað þennan tölvupóst.']
};

const escHtml = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export function buildPasswordResetEmail({ lang = 'ru', name = '', resetUrl = '' } = {}) {
  const code = Object.hasOwn(RESET_MAIL_COPY, lang) ? lang : 'en';
  const [subject, greetFmt, intro, btnLabel, ignore] = RESET_MAIL_COPY[code];
  const cleanName = String(name || '').trim() || 'StepTogether';
  const greeting = greetFmt.replace('{0}', cleanName);
  const text = `${greeting}\n\n${intro}\n${resetUrl}\n\n${ignore}`;
  const html = `<!doctype html><html><body style="margin:0;padding:24px 14px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0f172a">
    <div style="max-width:520px;margin:0 auto;background:#ffffff;border-radius:18px;padding:28px 24px;border:1px solid #e2e8f0">
      <div style="font-size:19px;font-weight:800;color:#4f46e5;margin-bottom:14px">✦ StepTogether</div>
      <p style="font-size:16px;font-weight:600;margin:0 0 12px">${escHtml(greeting)}</p>
      <p style="font-size:14.5px;line-height:1.55;color:#334155;margin:0 0 20px">${escHtml(intro)}</p>
      <div style="margin:0 0 22px">
        <a href="${escHtml(resetUrl)}" style="display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;font-weight:700;font-size:15px;padding:12px 22px;border-radius:12px">${escHtml(btnLabel)}</a>
      </div>
      <p style="font-size:12.5px;line-height:1.5;color:#64748b;word-break:break-all;margin:0 0 16px">${escHtml(resetUrl)}</p>
      <hr style="border:0;border-top:1px solid #e2e8f0;margin:16px 0">
      <p style="font-size:12.5px;line-height:1.5;color:#64748b;margin:0">${escHtml(ignore)}</p>
    </div>
  </body></html>`;
  return { subject, text, html };
}

export const BREVO_DAILY_LIMIT = 300;
export const RESET_COOLDOWN_MS = 5 * 60 * 1000;

export function utcDayKey(nowMs = Date.now()) {
  return new Date(nowMs).toISOString().slice(0, 10);
}

export function nextUtcMidnightMs(nowMs = Date.now()) {
  const d = new Date(nowMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1, 0, 0, 0, 0);
}

export function isBrevoQuotaError(err) {
  const st = Number(err?.brevoStatus || err?.status || 0);
  if (st === 429 || st === 402) return true;
  const msg = String(err?.brevoDetail || err?.message || '');
  return /quota|daily|limit|credit|exceeded|too many/i.test(msg);
}

export function computeActiveQueueEta(queueIndex, state, nowMs = Date.now(), dailyLimit = BREVO_DAILY_LIMIT) {
  const safeLimit = Math.max(1, Number(dailyLimit) || BREVO_DAILY_LIMIT);
  const idx = Math.max(0, Number(queueIndex) || 0);
  const today = utcDayKey(nowMs);
  const sentToday = state?.day === today ? Math.max(0, Number(state?.sentToday) || 0) : 0;
  const hitToday = state?.quotaHitDay === today;
  const availableToday = hitToday ? 0 : Math.max(0, safeLimit - sentToday);
  if (idx < availableToday) {
    const estimatedAt = nowMs + (idx + 1) * 3000;
    const waitSeconds = Math.max(5, Math.ceil((estimatedAt - nowMs) / 1000));
    return {
      queuePosition: idx + 1,
      estimatedAt,
      waitSeconds,
      waitMinutes: Math.max(1, Math.ceil(waitSeconds / 60))
    };
  }
  const remIdx = idx - availableToday;
  const extraDays = Math.floor(remIdx / safeLimit);
  const slotInDay = remIdx % safeLimit;
  const estimatedAt = nextUtcMidnightMs(nowMs) + extraDays * 86400000 + (slotInDay + 1) * 3000;
  const waitSeconds = Math.max(60, Math.ceil((estimatedAt - nowMs) / 1000));
  return {
    queuePosition: idx + 1,
    estimatedAt,
    waitSeconds,
    waitMinutes: Math.max(1, Math.ceil(waitSeconds / 60))
  };
}

export function readMailQuotaState(db, { decryptText, nowMs = Date.now() } = {}) {
  const today = utcDayKey(nowMs);
  let parsed = null;
  if (db) {
    try {
      const rawEnc = String(db.prepare("SELECT value FROM platform_settings WHERE key='mail_daily_quota_state_enc'").get()?.value || '').trim();
      if (rawEnc) {
        const jsonStr = typeof decryptText === 'function' ? String(decryptText(rawEnc) || '') : rawEnc;
        if (jsonStr) parsed = JSON.parse(jsonStr);
      }
    } catch {}
  }
  const baseQueue = Array.isArray(parsed?.queue)
    ? parsed.queue.filter((it) => it && typeof it.userId === 'string' && typeof it.email === 'string')
    : [];
  const rawRecent = (parsed?.recentByUser && typeof parsed.recentByUser === 'object') ? parsed.recentByUser : {};
  const recentByUser = {};
  for (const [uid, ts] of Object.entries(rawRecent)) {
    const num = Number(ts) || 0;
    if (num > 0 && nowMs - num < 86400000) recentByUser[uid] = num;
  }
  if (!parsed || parsed.day !== today) {
    return {
      day: today,
      sentToday: 0,
      quotaHitDay: '',
      recentByUser,
      queue: baseQueue
    };
  }
  return {
    day: today,
    sentToday: Math.max(0, Number(parsed.sentToday) || 0),
    quotaHitDay: typeof parsed.quotaHitDay === 'string' ? parsed.quotaHitDay : '',
    recentByUser,
    queue: baseQueue
  };
}

export function writeMailQuotaState(db, state, { encryptText } = {}) {
  if (!db || !state) return;
  const serialized = JSON.stringify({
    day: String(state.day || utcDayKey()),
    sentToday: Math.max(0, Number(state.sentToday) || 0),
    quotaHitDay: String(state.quotaHitDay || ''),
    recentByUser: state.recentByUser && typeof state.recentByUser === 'object' ? state.recentByUser : {},
    queue: Array.isArray(state.queue) ? state.queue.slice(0, 5000) : []
  });
  const stored = typeof encryptText === 'function' ? encryptText(serialized) : serialized;
  db.prepare("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('mail_daily_quota_state_enc',?)").run(stored);
}

export function maskApiKey(rawKey) {
  const k = String(rawKey || '').trim();
  if (!k) return '';
  if (k.length <= 12) return k.slice(0, 3) + '••••••';
  return `${k.slice(0, 8)}••••••••${k.slice(-4)}`;
}

export function getCloudMailConfig(db, { decryptText } = {}) {
  let dbSender = '';
  let dbEncKey = '';
  if (db) {
    try {
      dbSender = String(db.prepare("SELECT value FROM platform_settings WHERE key='mail_sender_email'").get()?.value || '').trim();
      dbEncKey = String(db.prepare("SELECT value FROM platform_settings WHERE key='mail_brevo_api_key_enc'").get()?.value || '').trim();
    } catch {}
  }
  const dbKey = dbEncKey && typeof decryptText === 'function' ? String(decryptText(dbEncKey) || '').trim() : '';
  const envSender = String(process.env.MAIL_SENDER_EMAIL || '').trim();
  const envKey = String(process.env.BREVO_API_KEY || '').trim();
  const senderEmail = (addressPattern.test(dbSender) ? dbSender : (addressPattern.test(envSender) ? envSender : ''));
  const apiKey = dbKey || envKey;
  const configured = Boolean(senderEmail && apiKey);
  return {
    configured,
    senderEmail: senderEmail || dbSender || envSender,
    senderName: 'StepTogether',
    apiKey,
    maskedKey: maskApiKey(apiKey)
  };
}

export async function sendBrevoOrConfiguredMail({
  db,
  decryptText,
  directory = path.join(root, 'data'),
  to,
  toName = '',
  subject,
  text,
  html = '',
  brevoApiUrl = process.env.BREVO_API_URL || 'https://api.brevo.com/v3/smtp/email'
}) {
  const recipient = String(to || '').trim();
  if (!addressPattern.test(recipient)) throw new Error('Invalid recipient');
  const cloud = getCloudMailConfig(db, { decryptText });
  if (cloud.configured) {
    const payload = {
      sender: { name: cloud.senderName, email: cloud.senderEmail },
      to: [{ email: recipient, ...(toName ? { name: String(toName).slice(0, 120) } : {}) }],
      subject: String(subject || 'StepTogether'),
      textContent: String(text || '')
    };
    if (html) payload.htmlContent = String(html);
    const res = await fetch(brevoApiUrl, {
      method: 'POST',
      headers: {
        'accept': 'application/json',
        'content-type': 'application/json',
        'api-key': cloud.apiKey
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15000)
    });
    if (!res.ok) {
      let detail = '';
      try {
        const errJson = await res.json();
        detail = String(errJson?.message || errJson?.code || '');
      } catch {
        detail = await res.text().catch(() => '');
      }
      const err = new Error(`Brevo HTTP ${res.status}${detail ? ': ' + detail.slice(0, 240) : ''}`);
      err.brevoStatus = res.status;
      err.brevoDetail = detail.slice(0, 240);
      throw err;
    }
    return { configured: true, sent: true, provider: 'brevo' };
  }
  return sendConfiguredMail({ directory, to: recipient, subject, text });
}

export function initRegistrationMail(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS registration_mail (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      created_at INTEGER NOT NULL,
      next_attempt INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      sent_at INTEGER
    );
    CREATE TRIGGER IF NOT EXISTS queue_registration_mail
    AFTER INSERT ON users
    WHEN lower(NEW.email) NOT LIKE '%@invite.local'
    BEGIN
      INSERT INTO registration_mail(user_id, created_at, next_attempt)
      VALUES (NEW.id, unixepoch(), unixepoch());
    END;
  `);
}

export async function deliverRegistrationMail(db, transport, sender, now = Math.floor(Date.now()/1000)) {
  const today = Math.floor(now / 86400) * 86400;
  const sentToday = db.prepare('SELECT count(*) AS n FROM registration_mail WHERE sent_at >= ?').get(today).n;
  if (sentToday >= dailyLimit) return 'idle';
  const job = db.prepare(`
    UPDATE registration_mail SET attempts=attempts+1,next_attempt=?
    WHERE user_id = (
      SELECT user_id FROM registration_mail
      WHERE sent_at IS NULL AND attempts < ? AND next_attempt <= ?
      ORDER BY created_at,user_id LIMIT 1
    ) RETURNING user_id,attempts
  `).get(now + retryDelay, maxAttempts, now);
  if (!job) return 'idle';
  const user = db.prepare('SELECT email FROM users WHERE id=?').get(job.user_id);
  if (!user || !addressPattern.test(user.email)) {
    db.prepare('UPDATE registration_mail SET attempts=? WHERE user_id=?').run(maxAttempts, job.user_id);
    return 'skipped';
  }
  try {
    await transport.sendMail({
      from: { name: 'StepTogether', address: sender },
      to: { address: user.email },
      subject: 'Добро пожаловать в StepTogether!',
      text: 'Вы успешно зарегистрировались в StepTogether. Ваш кабинет готов.\n\nВойдите с почтой и паролем, которые указали при регистрации.'
    });
  } catch {
    return 'retry';
  }
  db.prepare('UPDATE registration_mail SET sent_at=? WHERE user_id=?').run(now, job.user_id);
  return 'sent';
}

async function createMailTransport(sender, password) {
  if (!addressPattern.test(sender) || !password) throw new Error('Sender configuration is invalid');
  const { default: nodemailer } = await import('nodemailer');
  return nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    auth: { user: sender, pass: password.replace(/\s/g,'') },
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000
  });
}

export async function sendConfiguredMail({ directory = path.join(root, 'data'), to, subject, text }) {
  if (!addressPattern.test(String(to || ''))) throw new Error('Invalid recipient');
  const configPath = path.join(directory, 'registration-mail.local.json');
  let raw;
  try { raw = readFileSync(configPath, 'utf8'); }
  catch (error) {
    if (error.code === 'ENOENT') return { configured: false, sent: false };
    throw error;
  }
  const config = JSON.parse(raw.replace(/^\uFEFF/, ''));
  const transport = await createMailTransport(config.sender, decryptPassword(config.secret));
  await transport.sendMail({
    from: { name: 'StepTogether', address: config.sender },
    to: { address: to },
    subject,
    text
  });
  return { configured: true, sent: true };
}

function decryptPassword(value) {
  const command = [
    '$value = ConvertTo-SecureString ([Console]::In.ReadToEnd())',
    '$handle = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($value)',
    'try { [Console]::Write([Runtime.InteropServices.Marshal]::PtrToStringBSTR($handle)) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($handle) }'
  ].join('; ');
  return execFileSync('powershell.exe', ['-NoProfile','-NonInteractive','-Command',command], {
    input: value, encoding: 'utf8', windowsHide: true, timeout: 5000, stdio: ['pipe','pipe','pipe']
  });
}

export function startRegistrationMail(db, { directory = path.join(root,'data'), standalone = false } = {}) {
  initRegistrationMail(db);
  const configPath = path.join(directory,'registration-mail.local.json');
  let active = false;
  let savedConfig = '';
  let sender;
  let transport;
  let reportedError = false;
  let unreachable = 0;
  const poll = async () => {
    if (active) return;
    active = true;
    try {
      if (standalone) {
        try {
          const health = await fetch('http://127.0.0.1:8790/api/health', { signal: AbortSignal.timeout(3000) });
          unreachable = health.ok ? 0 : unreachable + 1;
        } catch { unreachable++; }
        if (unreachable >= 3) { clearInterval(timer); db.close(); return; }
        if (unreachable) return;
      }
      let raw;
      try { raw = readFileSync(configPath, 'utf8'); }
      catch (error) { if (error.code === 'ENOENT') return; throw error; }
      if (raw !== savedConfig) {
        const config = JSON.parse(raw.replace(/^\uFEFF/, ''));
        transport = await createMailTransport(config.sender, decryptPassword(config.secret));
        sender = config.sender;
        savedConfig = raw;
      }
      const result = await deliverRegistrationMail(db, transport, sender);
      if (result !== 'retry') reportedError = false;
      else if (!reportedError) {
        reportedError = true;
        console.error('Our Stage could not deliver a registration notice. A retry is scheduled.');
      }
    } catch {
      if (!reportedError) {
        reportedError = true;
        console.error('Our Stage could not start registration email delivery.');
      }
    } finally { active = false; }
  };
  const timer = setInterval(poll, 15000);
  if (!standalone) timer.unref();
  void poll();
  return () => clearInterval(timer);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const directory = path.join(root,'data');
  if (process.argv.includes('--verify')) {
    try {
      const input = [];
      for await (const chunk of process.stdin) input.push(chunk);
      const { sender, secret } = JSON.parse(Buffer.concat(input).toString('utf8'));
      const transport = await createMailTransport(sender, decryptPassword(secret));
      await transport.verify();
      console.log('Mail connection verified. No email was sent.');
    } catch {
      console.error('Could not authenticate the mail sender. Check the address and the app password.');
      process.exitCode = 1;
    }
  } else {
    const db = new DatabaseSync(path.join(directory,'our-stage.sqlite'));
    db.exec('PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');
    if (process.argv.includes('--prepare')) {
      const alreadyPrepared = db.prepare("SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='queue_registration_mail'").get();
      db.exec('BEGIN IMMEDIATE');
      try {
        initRegistrationMail(db);
        if (!alreadyPrepared && process.argv.includes('--include-existing')) {
          db.exec(`INSERT OR IGNORE INTO registration_mail(user_id,created_at,next_attempt)
            SELECT id,unixepoch(),unixepoch() FROM users WHERE lower(email) NOT LIKE '%@invite.local'`);
        }
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
      console.log('Registration email queue is ready.');
      db.close();
    } else {
      startRegistrationMail(db, { standalone: true });
    }
  }
}
