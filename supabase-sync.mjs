import {randomBytes, randomUUID} from 'node:crypto';
import {getOrCreateVapidKeys} from './web-push.mjs';

const TABLES = [
  { local: 'platform_settings', remote: 'st_platform_settings', pk: 'key', cols: ['key', 'value'] },
  { local: 'push_config', remote: 'st_push_config', pk: 'key', cols: ['key', 'value'] },
  { local: 'push_sent_log', remote: 'st_push_sent_log', pk: 'dedup_key', cols: ['dedup_key', 'sent_at'] },
  { local: 'users', remote: 'st_users', pk: 'id', cols: ['id', 'email', 'name', 'salt', 'password_hash', 'base_role', 'created_at'] },
  { local: 'coach_subscriptions', remote: 'st_coach_subscriptions', pk: 'user_id', cols: ['user_id', 'status', 'expires_at', 'note', 'updated_at'] },
  { local: 'sessions', remote: 'st_sessions', pk: 'hash', cols: ['hash', 'user_id', 'expires'] },
  { local: 'password_resets', remote: 'st_password_resets', pk: 'hash', cols: ['hash', 'user_id', 'expires', 'used'] },
  { local: 'native_bio_tokens', remote: 'st_native_bio_tokens', pk: 'hash', cols: ['hash', 'user_id', 'created_at'] },
  { local: 'passkeys', remote: 'st_passkeys', pk: 'id', cols: ['id', 'user_id', 'rp_id', 'public_key', 'alg', 'counter', 'label', 'created_at'] },
  { local: 'push_subscriptions', remote: 'st_push_subscriptions', pk: 'endpoint', cols: ['endpoint', 'user_id', 'p256dh', 'auth', 'lang', 'user_agent', 'updated_at'] },
  { local: 'groups', remote: 'st_groups', pk: 'id', cols: ['id', 'owner_id', 'name', 'chat_policy'] },
  { local: 'memberships', remote: 'st_memberships', pk: 'id', cols: ['id', 'user_id', 'group_id', 'role', 'child', 'permissions', 'details'] },
  { local: 'invites', remote: 'st_invites', pk: 'hash', cols: ['hash', 'group_id', 'role', 'revoked', 'token', 'child_id'] },
  { local: 'events', remote: 'st_events', pk: 'id', cols: ['id', 'group_id', 'author_id', 'title', 'type', 'date', 'start', 'end', 'details'] },
  { local: 'annotations', remote: 'st_annotations', pk: 'id', cols: ['id', 'kind', 'group_id', 'author_id', 'value'] },
  { local: 'group_media', remote: 'st_group_media', pk: 'id', cols: ['id', 'group_id', 'author_id', 'author_name', 'kind', 'title', 'note', 'filename', 'mime', 'size', 'storage_name', 'created_at'] },
  { local: 'preferences', remote: 'st_preferences', pk: 'user_id', cols: ['user_id', 'value'] },
  { local: 'user_appearance', remote: 'st_user_appearance', pk: 'user_id', cols: ['user_id', 'theme'] },
  {
    local: 'user_photos',
    remote: 'st_user_photos',
    pk: 'photo_key',
    cols: ['photo_key', 'mime', 'data', 'updated_at'],
    toRemote: (row) => ({
      photo_key: row.photo_key,
      mime: row.mime,
      data_b64: Buffer.from(row.data).toString('base64'),
      updated_at: row.updated_at
    }),
    fromRemote: (row) => [
      row.photo_key,
      row.mime,
      Buffer.from(row.data_b64 || '', 'base64'),
      row.updated_at ?? 0
    ]
  },
  { local: 'downloads', remote: 'st_downloads', pk: 'id', cols: ['id', 'kind', 'user_agent', 'created_at'] }
];

const TABLE_MAP = new Map(TABLES.map((t, idx) => [t.local, { ...t, order: idx }]));
const MEDIA_BUCKET = 'steptogether-media';

export function initCloudSchema(db) {
  if (!db.prepare('PRAGMA table_info(users)').all().some(x => x.name === 'created_at')) {
    db.exec('ALTER TABLE users ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0');
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS platform_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS coach_subscriptions (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      status TEXT NOT NULL DEFAULT 'trial',
      expires_at INTEGER,
      note TEXT NOT NULL DEFAULT '',
      updated_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS downloads (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL DEFAULT 'apk',
      user_agent TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS dirty_sync (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      tbl TEXT NOT NULL,
      op TEXT NOT NULL,
      pk TEXT NOT NULL
    );
  `);
}

const DEFAULT_APK_SHA256 = '0E:21:AB:4A:C5:83:30:14:7C:33:16:F5:EF:69:8B:89:7C:1D:F9:17:DC:BC:8B:80:FE:3E:2B:02:B1:14:38:43';
export const RELEASE_UPLOAD_APK_SHA256 = 'E3:A2:92:CF:47:D5:00:25:23:7E:A2:DD:ED:6C:9C:33:B7:DA:CF:92:4A:3F:71:10:14:A6:D5:17:A2:2B:94:89';
export const DEFAULT_OWNER_EMAIL = 'sergejsteinhauer83@gmail.com';
export const DEFAULT_OWNER_STAT_ORDER = ['installs', 'admins', 'packages', 'memory'];
export const DEFAULT_OWNER_TILE_ORDER = ['admins', 'tariff', 'memory', 'mail', 'iban', 'reset', 'security', 'legal_ads'];

export function normalizeOwnerOrder(rawInput, canonicalIds) {
  let parsed = rawInput;
  if (typeof rawInput === 'string') {
    try { parsed = JSON.parse(rawInput); } catch { parsed = []; }
  }
  const allowed = new Set(canonicalIds);
  const out = [];
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      let id = String(item || '').trim();
      if (id === 'groups' && allowed.has('packages')) id = 'packages';
      if (allowed.has(id) && !out.includes(id)) out.push(id);
    }
  }
  for (const id of canonicalIds) {
    if (!out.includes(id)) out.push(id);
  }
  return out;
}

export function sanitizeStoreHttpsUrl(raw) {
  const s = String(raw || '').trim().slice(0, 400);
  if (!s) return '';
  try {
    const u = new URL(/^https?:\/\//i.test(s) ? s : 'https://' + s);
    if (u.protocol !== 'https:') return '';
    return u.href;
  } catch {
    return '';
  }
}

export function getAppDistributionConfig(db) {
  let pkg = String(getSetting(db, 'android_package_name', 'com.steptogether.app') || 'com.steptogether.app').trim();
  if (pkg === 'app.nashascena.demo') {
    pkg = 'com.steptogether.app';
    try { setSetting(db, 'android_package_name', pkg); } catch {}
  }
  let rawGpUrl = String(getSetting(db, 'google_play_url', '') || '');
  if (rawGpUrl.includes('id=app.nashascena.demo')) {
    rawGpUrl = rawGpUrl.replace(/id=app\.nashascena\.demo/g, 'id=com.steptogether.app');
    try { setSetting(db, 'google_play_url', rawGpUrl); } catch {}
  }
  const rawFps = String(getSetting(db, 'android_sha256_fingerprints', DEFAULT_APK_SHA256) || '');
  const fps = [...new Set(
    [DEFAULT_APK_SHA256, RELEASE_UPLOAD_APK_SHA256, ...rawFps.split(/[\s,;]+/)]
      .map((x) => x.trim().toUpperCase())
      .filter((x) => /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(x))
  )];
  return {
    androidPackage: /^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/.test(pkg) ? pkg : 'com.steptogether.app',
    sha256Fingerprints: fps,
    googlePlayUrl: sanitizeStoreHttpsUrl(rawGpUrl),
    appleStoreUrl: sanitizeStoreHttpsUrl(getSetting(db, 'apple_store_url', '')),
    macStoreUrl: sanitizeStoreHttpsUrl(getSetting(db, 'mac_store_url', '')),
    appleAppId: String(getSetting(db, 'apple_app_id', '') || '').trim().slice(0, 120)
  };
}

export function ensureDefaultSettings(db) {
  const defaults = [
    ['default_trial_days', '14'],
    ['price_label', '12 € / месяц'],
    ['monthly_price_label', '15 € / месяц'],
    ['payment_contact', 'Для активации или продления подписки администратора свяжитесь с владельцем платформы StepTogether.'],
    ['default_max_groups', '4'],
    ['default_max_coaches', '3'],
    ['media_retention_days', '30'],
    ['store_fee_percent', '15'],
    ['extra_slot_period', 'year'],
    ['extra_group_price', ''],
    ['extra_coach_price', ''],
    ['iban_holder', ''],
    ['iban_number', ''],
    ['iban_bic', ''],
    ['iban_webhook_secret', randomBytes(20).toString('base64url')],
    ['google_play_url', ''],
    ['apple_store_url', ''],
    ['mac_store_url', ''],
    ['android_package_name', 'com.steptogether.app'],
    ['android_sha256_fingerprints', DEFAULT_APK_SHA256],
    ['apple_app_id', ''],
    ['fcm_service_account_enc', ''],
    ['mail_sender_email', ''],
    ['mail_brevo_api_key_enc', ''],
    ['owner_recovery_email', DEFAULT_OWNER_EMAIL],
    ['owner_auto_lock_min', '15'],
    ['owner_stat_order', JSON.stringify(DEFAULT_OWNER_STAT_ORDER)],
    ['owner_tile_order', JSON.stringify(DEFAULT_OWNER_TILE_ORDER)],
    ['legal_owner_name', 'Sergej Steinhauer'],
    ['legal_email', 'steptogether2027@gmail.com'],
    ['legal_address', ''],
    ['legal_phone', ''],
    ['legal_vat_note', 'Kleinunternehmer gemäß § 19 UStG'],
    ['ads_enabled', '0'],
    ['ads_mode', 'custom'],
    ['ads_max_per_day', '3'],
    ['ads_delay_seconds', '20'],
    ['ads_skip_seconds', '5'],
    ['ads_cooldown_minutes', '180'],
    ['ads_banner_title', ''],
    ['ads_banner_text', ''],
    ['ads_banner_url', ''],
    ['ads_banner_image_url', ''],
    ['ads_admob_client', ''],
    ['ads_admob_slot', ''],
    ['ads_impressions_total', '0'],
    ['ads_clicks_total', '0'],
    ['adfree_year_price', '2,99']
  ];
  const stmt = db.prepare('INSERT OR IGNORE INTO platform_settings(key, value) VALUES (?, ?)');
  for (const [k, v] of defaults) stmt.run(k, v);
  if (getSetting(db, 'android_package_name', '') === 'app.nashascena.demo') {
    setSetting(db, 'android_package_name', 'com.steptogether.app');
  }
  const curGpUrl = String(getSetting(db, 'google_play_url', '') || '');
  if (curGpUrl.includes('id=app.nashascena.demo')) {
    setSetting(db, 'google_play_url', curGpUrl.replace(/id=app\.nashascena\.demo/g, 'id=com.steptogether.app'));
  }
}

export function installSyncTriggers(db) {
  for (const t of TABLES) {
    db.exec(`
      CREATE TRIGGER IF NOT EXISTS sync_ins_${t.local} AFTER INSERT ON ${t.local}
      BEGIN INSERT INTO dirty_sync(tbl, op, pk) VALUES ('${t.local}', 'upsert', NEW.${t.pk}); END;
      CREATE TRIGGER IF NOT EXISTS sync_upd_${t.local} AFTER UPDATE ON ${t.local}
      BEGIN INSERT INTO dirty_sync(tbl, op, pk) VALUES ('${t.local}', 'upsert', NEW.${t.pk}); END;
      CREATE TRIGGER IF NOT EXISTS sync_del_${t.local} AFTER DELETE ON ${t.local}
      BEGIN INSERT INTO dirty_sync(tbl, op, pk) VALUES ('${t.local}', 'delete', OLD.${t.pk}); END;
    `);
  }
}

function makeHeaders(supabaseKey, extra = {}) {
  const h = { apikey: supabaseKey, ...extra };
  if (supabaseKey.startsWith('eyJ')) {
    h.Authorization = `Bearer ${supabaseKey}`;
  }
  return h;
}

export function createSupabaseSync(db, {
  supabaseUrl = (process.env.SUPABASE_URL || '').replace(/\/+$/, ''),
  supabaseKey = (process.env.SUPABASE_SERVICE_KEY || '').trim()
} = {}) {
  const enabled = Boolean(supabaseUrl && supabaseKey);
  let flushing = false;
  let lastSyncError = '';
  let lastSyncedAt = 0;

  async function bootstrap() {
    if (!enabled) {
      ensureDefaultSettings(db);
      getOrCreateVapidKeys(db);
      installSyncTriggers(db);
      db.exec('DELETE FROM dirty_sync');
      return { enabled: false };
    }

    const fetched = await Promise.all(
      TABLES.map(async (t) => {
        const res = await fetch(`${supabaseUrl}/rest/v1/${t.remote}?select=*&limit=10000`, {
          headers: makeHeaders(supabaseKey, { Accept: 'application/json' }),
          signal: AbortSignal.timeout(20000)
        });
        if (!res.ok) {
          const errText = await res.text().catch(() => '');
          throw new Error(`Supabase bootstrap failed on ${t.remote}: HTTP ${res.status} ${errText}`);
        }
        const rows = await res.json();
        return { t, rows: Array.isArray(rows) ? rows : [] };
      })
    );

    db.exec('PRAGMA foreign_keys = OFF');
    try {
      db.exec('BEGIN IMMEDIATE');
      try {
        for (const { t, rows } of fetched) {
          if (rows.length > 0) {
            const colsSql = t.cols.map(c => `"${c}"`).join(',');
            const placeholders = t.cols.map(() => '?').join(',');
            const insert = db.prepare(`INSERT OR REPLACE INTO ${t.local}(${colsSql}) VALUES (${placeholders})`);
            for (const r of rows) {
              const vals = t.fromRemote ? t.fromRemote(r) : t.cols.map(c => r[c] ?? null);
              insert.run(...vals);
            }
          }
        }
        db.exec('COMMIT');
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    } finally {
      db.exec('PRAGMA foreign_keys = ON');
    }

    installSyncTriggers(db);
    ensureDefaultSettings(db);
    const remoteHadVapid = fetched.some(({ t, rows }) => t.local === 'push_config' && rows.some((r) => r?.key === 'vapid'));
    getOrCreateVapidKeys(db);
    if (!remoteHadVapid) {
      db.prepare("INSERT INTO dirty_sync(tbl, op, pk) VALUES ('push_config', 'upsert', 'vapid')").run();
    }
    if (!getSetting(db, 'dual_tariff_seeded_20261221k', '')) {
      setSetting(db, 'price_label', '12 € / месяц');
      setSetting(db, 'monthly_price_label', '15 € / месяц');
      setSetting(db, 'monthly_price_custom', '1');
      setSetting(db, 'dual_tariff_seeded_20261221k', '1');
    }
    await flush();
    lastSyncedAt = Date.now();
    return { enabled: true };
  }

  let activeFlushPromise = null;
  let flushAgain = false;

  async function runSingleFlushPass() {
    const entries = db.prepare('SELECT seq, tbl, op, pk FROM dirty_sync ORDER BY seq ASC LIMIT 500').all();
    if (!entries.length) return;
    if (entries.length === 500) flushAgain = true;
    const maxSeq = entries[entries.length - 1].seq;

    const latest = new Map();
    for (const e of entries) {
      latest.set(`${e.tbl}:${e.pk}`, e);
    }

    const upsertsByTable = new Map();
    const deletes = [];
    for (const e of latest.values()) {
      const meta = TABLE_MAP.get(e.tbl);
      if (!meta) continue;
      if (e.op === 'delete') {
        deletes.push({ meta, pk: e.pk });
      } else {
        const row = db.prepare(`SELECT * FROM ${meta.local} WHERE "${meta.pk}" = ?`).get(e.pk);
        if (row) {
          if (!upsertsByTable.has(meta.local)) upsertsByTable.set(meta.local, { meta, rows: [] });
          let clean;
          if (meta.toRemote) {
            clean = meta.toRemote(row);
          } else {
            clean = {};
            for (const c of meta.cols) clean[c] = row[c] ?? null;
          }
          upsertsByTable.get(meta.local).rows.push(clean);
        } else {
          deletes.push({ meta, pk: e.pk });
        }
      }
    }

    const sortedUpserts = [...upsertsByTable.values()].sort((a, b) => a.meta.order - b.meta.order);
    for (const group of sortedUpserts) {
      const res = await fetch(`${supabaseUrl}/rest/v1/${group.meta.remote}?on_conflict=${group.meta.pk}`, {
        method: 'POST',
        headers: makeHeaders(supabaseKey, {
          'Content-Type': 'application/json',
          'Prefer': 'resolution=merge-duplicates,return=minimal'
        }),
        body: JSON.stringify(group.rows),
        signal: AbortSignal.timeout(15000)
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => '');
        throw new Error(`Supabase upsert failed on ${group.meta.remote}: HTTP ${res.status} ${errText}`);
      }
    }

    deletes.sort((a, b) => b.meta.order - a.meta.order);
    for (const item of deletes) {
      const res = await fetch(`${supabaseUrl}/rest/v1/${item.meta.remote}?${item.meta.pk}=eq.${encodeURIComponent(item.pk)}`, {
        method: 'DELETE',
        headers: makeHeaders(supabaseKey, { 'Prefer': 'return=minimal' }),
        signal: AbortSignal.timeout(10000)
      });
      if (!res.ok) {
        const errText = await res.text().catch(() => '');
        throw new Error(`Supabase delete failed on ${item.meta.remote}: HTTP ${res.status} ${errText}`);
      }
    }

    db.prepare('DELETE FROM dirty_sync WHERE seq <= ?').run(maxSeq);
    lastSyncError = '';
    lastSyncedAt = Date.now();
  }

  async function flush() {
    if (!enabled) {
      db.exec('DELETE FROM dirty_sync');
      return;
    }
    if (activeFlushPromise) {
      flushAgain = true;
      return activeFlushPromise;
    }
    activeFlushPromise = (async () => {
      flushing = true;
      try {
        do {
          flushAgain = false;
          await runSingleFlushPass();
        } while (flushAgain);
      } catch (err) {
        lastSyncError = String(err?.message || 'sync_error').slice(0, 180);
        console.error('Supabase sync retry scheduled:', err.message);
      } finally {
        flushing = false;
        activeFlushPromise = null;
      }
    })();
    return activeFlushPromise;
  }

  function getHealth() {
    let pendingCount = 0;
    try {
      pendingCount = Number(db.prepare('SELECT count(*) AS n FROM dirty_sync').get()?.n || 0);
    } catch {}
    return {
      ok: !lastSyncError,
      enabled,
      pendingCount,
      lastSyncedAt,
      lastError: lastSyncError
    };
  }

  async function uploadMedia(storageName, mime, buf) {
    if (!enabled || !storageName || !buf) return;
    try {
      await fetch(`${supabaseUrl}/storage/v1/object/${MEDIA_BUCKET}/${encodeURIComponent(storageName)}`, {
        method: 'POST',
        headers: makeHeaders(supabaseKey, {
          'Content-Type': mime || 'application/octet-stream',
          'x-upsert': 'true'
        }),
        body: buf,
        signal: AbortSignal.timeout(30000)
      });
    } catch (err) {
      console.error('Media cloud backup warning:', err.message);
    }
  }

  async function downloadMedia(storageName) {
    if (!enabled || !storageName) return null;
    try {
      const res = await fetch(`${supabaseUrl}/storage/v1/object/${MEDIA_BUCKET}/${encodeURIComponent(storageName)}`, {
        headers: makeHeaders(supabaseKey),
        signal: AbortSignal.timeout(30000)
      });
      if (!res.ok) return null;
      return Buffer.from(await res.arrayBuffer());
    } catch {
      return null;
    }
  }

  async function deleteMedia(storageNames) {
    if (!enabled) return;
    const list = (Array.isArray(storageNames) ? storageNames : [storageNames]).filter(Boolean);
    for (const name of list) {
      try {
        await fetch(`${supabaseUrl}/storage/v1/object/${MEDIA_BUCKET}/${encodeURIComponent(name)}`, {
          method: 'DELETE',
          headers: makeHeaders(supabaseKey),
          signal: AbortSignal.timeout(10000)
        });
      } catch {}
    }
  }

  return { enabled, getHealth, bootstrap, flush, uploadMedia, downloadMedia, deleteMedia };
}

export function getSetting(db, key, fallback = '') {
  return db.prepare('SELECT value FROM platform_settings WHERE key = ?').get(key)?.value ?? fallback;
}

export function setSetting(db, key, value) {
  db.prepare('INSERT OR REPLACE INTO platform_settings(key, value) VALUES (?, ?)').run(key, String(value ?? ''));
}

export function normalizeIban(raw) {
  return String(raw || '').replace(/[\s-]+/g, '').toUpperCase().slice(0, 34);
}

export function isValidIbanChecksum(raw) {
  const clean = normalizeIban(raw);
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  if (clean.startsWith('DE') && clean.length !== 22) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let digits = '';
  for (let i = 0; i < rearranged.length; i++) {
    const ch = rearranged.charCodeAt(i);
    digits += ch >= 65 && ch <= 90 ? String(ch - 55) : rearranged[i];
  }
  try {
    return BigInt(digits) % 97n === 1n;
  } catch {
    return false;
  }
}

export function formatIbanDisplay(raw) {
  const clean = normalizeIban(raw);
  if (!clean) return '';
  return clean.replace(/(.{4})/g, '$1 ').trim();
}

export function parseEuroPriceCents(raw) {
  const s = String(raw || '').replace(/[€\s]/g, '').replace(',', '.').trim();
  if (!s) return 0;
  const num = Number(s);
  if (!Number.isFinite(num) || num <= 0 || num > 50000) return 0;
  return Math.round(num * 100);
}

export function parseFlexiblePriceCents(raw) {
  const direct = parseEuroPriceCents(raw);
  if (direct > 0) return direct;
  const m = String(raw || '').match(/(\d+(?:[.,]\d{1,2})?)/);
  if (!m) return 0;
  const num = Number(m[1].replace(',', '.'));
  if (!Number.isFinite(num) || num <= 0 || num > 50000) return 0;
  return Math.round(num * 100);
}

export function normalizeExtraSlotPeriod(raw) {
  const v = String(raw || '').trim().toLowerCase();
  return (v === 'month' || v === 'once' || v === 'year') ? v : 'year';
}

export function formatEuroCents(cents) {
  const n = Number(cents || 0);
  if (!Number.isFinite(n) || n <= 0) return '';
  return (n / 100).toFixed(2).replace('.', ',') + ' €';
}

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
}
function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}
function rsGeneratorPoly(deg) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < deg; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}
function rsRemainder(data, deg) {
  const poly = rsGeneratorPoly(deg);
  const rem = new Uint8Array(deg);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[deg - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < deg; j++) rem[j] ^= gfMul(poly[j + 1], factor);
    }
  }
  return rem;
}

const QR_M_SPECS = [
  null,
  [10, 1, 16, 0, 0, []],
  [16, 1, 28, 0, 0, [6, 18]],
  [26, 1, 44, 0, 0, [6, 22]],
  [18, 2, 32, 0, 0, [6, 26]],
  [24, 2, 43, 0, 0, [6, 30]],
  [16, 4, 27, 0, 0, [6, 34]],
  [18, 4, 31, 0, 0, [6, 22, 38]],
  [22, 2, 38, 2, 39, [6, 24, 42]],
  [22, 3, 36, 2, 37, [6, 26, 46]],
  [26, 4, 43, 1, 44, [6, 28, 50]],
  [30, 1, 50, 4, 51, [6, 30, 54]],
  [22, 6, 36, 2, 37, [6, 32, 58]]
];

const QR_MASKS = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (_, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
];

function qrPenalty(grid, size) {
  let score = 0;
  for (let pass = 0; pass < 2; pass++) {
    for (let i = 0; i < size; i++) {
      let runColor = -1, runLen = 0, h = 0;
      for (let j = 0; j < size; j++) {
        const val = pass === 0 ? grid[i * size + j] : grid[j * size + i];
        if (val === runColor) {
          runLen++;
          if (runLen === 5) score += 3;
          else if (runLen > 5) score += 1;
        } else {
          runColor = val;
          runLen = 1;
        }
        h = ((h << 1) & 0x7ff) | val;
        if (j >= 10 && (h === 0b10111010000 || h === 0b00001011101)) score += 40;
      }
    }
  }
  let dark = 0;
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = grid[r * size + c];
      if (v === grid[r * size + c + 1] && v === grid[(r + 1) * size + c] && v === grid[(r + 1) * size + c + 1]) score += 3;
    }
  }
  for (let i = 0; i < grid.length; i++) if (grid[i]) dark++;
  const k = Math.abs(dark * 20 - grid.length * 10) / grid.length;
  score += Math.floor(k) * 10;
  return score;
}

export function encodeQrMatrix(text) {
  const bytes = Buffer.from(String(text || ''), 'utf8');
  let version = 0;
  for (let v = 1; v < QR_M_SPECS.length; v++) {
    const [, g1B, g1D, g2B, g2D] = QR_M_SPECS[v];
    const totalData = g1B * g1D + g2B * g2D;
    const countBits = v <= 9 ? 8 : 16;
    if (4 + countBits + bytes.length * 8 <= totalData * 8) {
      version = v;
      break;
    }
  }
  if (!version) throw new Error('qr_payload_too_long');

  const [ecLen, g1B, g1D, g2B, g2D, align] = QR_M_SPECS[version];
  const totalData = g1B * g1D + g2B * g2D;
  const countBits = version <= 9 ? 8 : 16;
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(bytes.length, countBits);
  for (const b of bytes) pushBits(b, 8);
  const maxBits = totalData * 8;
  const term = Math.min(4, maxBits - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);
  const dataCodewords = new Uint8Array(totalData);
  const byteCount = bits.length / 8;
  for (let i = 0; i < byteCount; i++) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i * 8 + j];
    dataCodewords[i] = v;
  }
  for (let i = byteCount, p = 0; i < totalData; i++, p ^= 1) {
    dataCodewords[i] = p === 0 ? 0xec : 0x11;
  }

  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (let b = 0; b < g1B + g2B; b++) {
    const len = b < g1B ? g1D : g2D;
    const slice = dataCodewords.subarray(offset, offset + len);
    offset += len;
    dataBlocks.push(slice);
    ecBlocks.push(rsRemainder(slice, ecLen));
  }
  const interleaved = [];
  const maxD = Math.max(g1D, g2D);
  for (let col = 0; col < maxD; col++) {
    for (const blk of dataBlocks) if (col < blk.length) interleaved.push(blk[col]);
  }
  for (let col = 0; col < ecLen; col++) {
    for (const blk of ecBlocks) interleaved.push(blk[col]);
  }

  const size = version * 4 + 17;
  const baseGrid = new Uint8Array(size * size);
  const isFunc = new Uint8Array(size * size);
  const setFunc = (r, c, dark) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    baseGrid[r * size + c] = dark ? 1 : 0;
    isFunc[r * size + c] = 1;
  };
  const placeFinder = (topR, leftC) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onRing = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(topR + dr, leftC + dc, inOuter && (onRing || inCore));
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }
  for (let i = 0; i < align.length; i++) {
    for (let j = 0; j < align.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === align.length - 1) || (i === align.length - 1 && j === 0)) continue;
      const cr = align[i], cc = align[j];
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFunc(cr + dr, cc + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
        }
      }
    }
  }
  setFunc(size - 8, 8, true);
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      if (!isFunc[8 * size + i]) isFunc[8 * size + i] = 1;
      if (!isFunc[i * size + 8]) isFunc[i * size + 8] = 1;
    }
  }
  for (let i = 0; i < 8; i++) {
    isFunc[8 * size + (size - 1 - i)] = 1;
    if (i < 7) isFunc[(size - 1 - i) * size + 8] = 1;
  }
  if (version >= 7) {
    let rem = version << 12;
    for (let i = 17; i >= 12; i--) if ((rem >> i) & 1) rem ^= 0x1f25 << (i - 12);
    const verBits = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = ((verBits >> i) & 1) === 1;
      const a = Math.floor(i / 3), b = i % 3;
      setFunc(size - 11 + b, a, bit);
      setFunc(a, size - 11 + b, bit);
    }
  }

  let bitIdx = 0;
  const totalStreamBits = interleaved.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (isFunc[r * size + c]) continue;
        let bit = 0;
        if (bitIdx < totalStreamBits) {
          bit = (interleaved[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        baseGrid[r * size + c] = bit;
      }
    }
    upward = !upward;
  }

  const writeFormat = (grid, maskId) => {
    const data5 = maskId & 7; // ECC Level M = 00
    let rem = data5 << 10;
    for (let i = 14; i >= 10; i--) if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
    const fmt = ((data5 << 10) | rem) ^ 0x5412;
    const bit = (i) => (fmt >> i) & 1;
    const topCols = [0, 1, 2, 3, 4, 5, 7, 8];
    for (let k = 0; k < 8; k++) grid[8 * size + topCols[k]] = bit(14 - k);
    const leftRows = [7, 5, 4, 3, 2, 1, 0];
    for (let k = 0; k < 7; k++) grid[leftRows[k] * size + 8] = bit(6 - k);
    for (let k = 0; k < 7; k++) grid[(size - 1 - k) * size + 8] = bit(14 - k);
    for (let k = 0; k < 8; k++) grid[8 * size + (size - 8 + k)] = bit(7 - k);
  };

  let bestGrid = null, bestScore = Infinity;
  for (let m = 0; m < 8; m++) {
    const cand = new Uint8Array(baseGrid);
    const fn = QR_MASKS[m];
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r * size + c] && fn(r, c)) cand[r * size + c] ^= 1;
      }
    }
    writeFormat(cand, m);
    const sc = qrPenalty(cand, size);
    if (sc < bestScore) {
      bestScore = sc;
      bestGrid = cand;
    }
  }
  return { size, grid: bestGrid, version };
}

export function encodeQrSvgDataUrl(text) {
  const { size, grid } = encodeQrMatrix(text);
  const pad = 4;
  const dim = size + pad * 2;
  let d = '';
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (grid[r * size + c]) {
        let len = 1;
        while (c + len < size && grid[r * size + c + len]) len++;
        d += `M${c + pad} ${r + pad}h${len}v1h-${len}z`;
        c += len;
      } else {
        c++;
      }
    }
  }
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="#ffffff"/><path fill="#0b0f19" d="${d}"/></svg>`;
  return 'data:image/svg+xml;base64,' + Buffer.from(svg, 'utf8').toString('base64');
}

export function buildEpcGiroCodePayload({ bic = '', holder, iban, amountCents, reference }) {
  const cleanIban = normalizeIban(iban);
  const cleanBic = String(bic || '').replace(/\s+/g, '').toUpperCase().slice(0, 11);
  const cleanHolder = String(holder || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 70);
  const cleanRef = String(reference || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 140);
  const eurStr = amountCents > 0 ? 'EUR' + (amountCents / 100).toFixed(2) : '';
  return [
    'BCD',
    '002',
    '1',
    'SCT',
    cleanBic,
    cleanHolder,
    cleanIban,
    eurStr,
    '',
    '',
    cleanRef
  ].join('\n');
}

export function isAdminAdsDisabled(db, adminId) {
  if (!adminId) return false;
  return getSetting(db, 'admin_ads_off:' + adminId, '0') === '1';
}

export function setAdminAdsDisabled(db, adminId, disabled) {
  if (!adminId) return false;
  const flag = Boolean(disabled);
  setSetting(db, 'admin_ads_off:' + adminId, flag ? '1' : '0');
  return flag;
}

export function getUserAdFreeRecord(db, userId, nowMs = Date.now()) {
  const fallback = { active: false, untilMs: 0, updatedAt: 0, source: '', orderCode: '' };
  if (!userId) return fallback;
  const raw = getSetting(db, 'adfree:' + userId, '');
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw);
    const untilMs = Math.max(0, Math.trunc(Number(parsed?.untilMs || 0)));
    return {
      active: untilMs > nowMs,
      untilMs,
      updatedAt: Number(parsed?.updatedAt || 0),
      source: String(parsed?.source || ''),
      orderCode: String(parsed?.orderCode || '')
    };
  } catch {
    return fallback;
  }
}

export function grantUserAdFreeDays(db, userId, { days = 365, source = 'owner', orderCode = '' } = {}) {
  if (!userId) throw Object.assign(new Error('invalid'), { status: 400 });
  const now = Date.now();
  const prev = getUserAdFreeRecord(db, userId, now);
  const baseMs = Math.max(now, prev.untilMs || 0);
  const cleanDays = Math.max(1, Math.min(3650, Math.trunc(Number(days || 365))));
  const untilMs = baseMs + cleanDays * 86400 * 1000;
  const rec = {
    untilMs,
    updatedAt: now,
    source: String(source || 'owner'),
    orderCode: String(orderCode || '')
  };
  setSetting(db, 'adfree:' + userId, JSON.stringify(rec));
  return { active: true, ...rec };
}

export function recordAdEvent(db, kind) {
  const key = kind === 'click' ? 'ads_clicks_total' : 'ads_impressions_total';
  const cur = Math.max(0, Math.trunc(Number(getSetting(db, key, '0')) || 0));
  const next = cur + 1;
  setSetting(db, key, String(next));
  return next;
}

export function createModerationReport(db, {
  reporterId = '',
  reporterName = '',
  targetUserId = '',
  targetUserName = '',
  groupId = '',
  groupName = '',
  chatId = '',
  messageId = '',
  messageSnippet = '',
  reason = 'other',
  details = ''
} = {}) {
  const id = 'rep-' + Date.now().toString(36) + '-' + randomBytes(3).toString('hex');
  const rec = {
    id,
    status: 'open',
    reporterId: String(reporterId || '').slice(0, 100),
    reporterName: String(reporterName || '').slice(0, 140),
    targetUserId: String(targetUserId || '').slice(0, 100),
    targetUserName: String(targetUserName || '').slice(0, 140),
    groupId: String(groupId || '').slice(0, 120),
    groupName: String(groupName || '').slice(0, 140),
    chatId: String(chatId || '').slice(0, 140),
    messageId: String(messageId || '').slice(0, 140),
    messageSnippet: String(messageSnippet || '').slice(0, 220),
    reason: String(reason || 'other').slice(0, 60),
    details: String(details || '').slice(0, 400),
    createdAt: Date.now(),
    resolvedAt: 0,
    resolution: ''
  };
  setSetting(db, 'mod_report:' + id, JSON.stringify(rec));
  return rec;
}

export function listModerationReports(db) {
  const rows = db.prepare("SELECT value FROM platform_settings WHERE key LIKE 'mod_report:%'").all();
  const out = [];
  for (const r of rows) {
    try {
      const item = JSON.parse(r.value);
      if (item && item.id) out.push(item);
    } catch {}
  }
  out.sort((a, b) => {
    const aOpen = a.status === 'open' ? 1 : 0;
    const bOpen = b.status === 'open' ? 1 : 0;
    if (aOpen !== bOpen) return bOpen - aOpen;
    return Number(b.createdAt || 0) - Number(a.createdAt || 0);
  });
  return out.slice(0, 100);
}

export function resolveModerationReport(db, reportId, { resolution = 'reviewed' } = {}) {
  const cleanId = String(reportId || '').trim();
  if (!cleanId) return null;
  const raw = getSetting(db, 'mod_report:' + cleanId, '');
  if (!raw) return null;
  let rec = null;
  try { rec = JSON.parse(raw); } catch { return null; }
  if (!rec || !rec.id) return null;
  rec.status = 'resolved';
  rec.resolvedAt = Date.now();
  rec.resolution = String(resolution || 'reviewed').slice(0, 60);
  setSetting(db, 'mod_report:' + cleanId, JSON.stringify(rec));
  return rec;
}

export function getLegalAndAdsConfig(db) {
  const qCfg = getQuotaConfig(db);
  const ownerName = String(getSetting(db, 'legal_owner_name', 'Sergej Steinhauer') || 'Sergej Steinhauer').trim().slice(0, 140);
  const email = String(getSetting(db, 'legal_email', 'steptogether2027@gmail.com') || 'steptogether2027@gmail.com').trim().slice(0, 254);
  const address = String(getSetting(db, 'legal_address', '') || '').trim().slice(0, 400);
  const phone = String(getSetting(db, 'legal_phone', '') || '').trim().slice(0, 60);
  const vatNote = String(getSetting(db, 'legal_vat_note', 'Kleinunternehmer gemäß § 19 UStG') || '').trim().slice(0, 240);
  const rawRet = Number(getSetting(db, 'media_retention_days', '30'));
  const mediaRetentionDays = Number.isFinite(rawRet) && rawRet >= 0 ? Math.min(3650, Math.trunc(rawRet)) : 30;

  const adsEnabled = getSetting(db, 'ads_enabled', '0') === '1';
  const rawMode = String(getSetting(db, 'ads_mode', 'custom') || 'custom').trim().toLowerCase();
  const adsMode = rawMode === 'admob' ? 'admob' : 'custom';
  const rawMax = Number(getSetting(db, 'ads_max_per_day', '3'));
  const maxPerDay = Number.isFinite(rawMax) && rawMax >= 1 ? Math.min(20, Math.trunc(rawMax)) : 3;
  const rawDelay = Number(getSetting(db, 'ads_delay_seconds', '20'));
  const delaySeconds = Number.isFinite(rawDelay) && rawDelay >= 0 ? Math.min(600, Math.trunc(rawDelay)) : 20;
  const rawSkip = Number(getSetting(db, 'ads_skip_seconds', '5'));
  const skipSeconds = Number.isFinite(rawSkip) && rawSkip >= 0 ? Math.min(30, Math.trunc(rawSkip)) : 5;
  const rawCool = Number(getSetting(db, 'ads_cooldown_minutes', '180'));
  const cooldownMinutes = Number.isFinite(rawCool) && rawCool >= 0 ? Math.min(1440, Math.trunc(rawCool)) : 180;

  const bannerTitle = String(getSetting(db, 'ads_banner_title', '') || '').trim().slice(0, 140);
  const bannerText = String(getSetting(db, 'ads_banner_text', '') || '').trim().slice(0, 400);
  const bannerUrl = sanitizeStoreHttpsUrl(getSetting(db, 'ads_banner_url', ''));
  const bannerImageUrl = sanitizeStoreHttpsUrl(getSetting(db, 'ads_banner_image_url', ''));
  const admobClient = String(getSetting(db, 'ads_admob_client', '') || '').trim().slice(0, 80);
  const admobSlot = String(getSetting(db, 'ads_admob_slot', '') || '').trim().slice(0, 80);
  const impressionsTotal = Math.max(0, Math.trunc(Number(getSetting(db, 'ads_impressions_total', '0')) || 0));
  const clicksTotal = Math.max(0, Math.trunc(Number(getSetting(db, 'ads_clicks_total', '0')) || 0));

  const adFreeYearPriceRaw = String(getSetting(db, 'adfree_year_price', '2,99') || '2,99').trim().slice(0, 30);
  const adFreeYearCents = parseFlexiblePriceCents(adFreeYearPriceRaw);
  const adFreeYearFormatted = formatEuroCents(adFreeYearCents) || (adFreeYearPriceRaw ? `${adFreeYearPriceRaw} €` : '2,99 €');

  return {
    ownerName,
    email,
    address,
    phone,
    vatNote,
    mediaRetentionDays,
    adsEnabled,
    adsMode,
    maxPerDay,
    delaySeconds,
    skipSeconds,
    cooldownMinutes,
    bannerTitle,
    bannerText,
    bannerUrl,
    bannerImageUrl,
    admobClient,
    admobSlot,
    impressionsTotal,
    clicksTotal,
    adFreeYearPriceRaw,
    adFreeYearCents,
    adFreeYearFormatted,
    ibanReady: qCfg.ibanReady,
    paymentContact: getSetting(db, 'payment_contact', '')
  };
}

export function getQuotaConfig(db) {
  const rawMaxG = Number(getSetting(db, 'default_max_groups', '4'));
  const baseMaxGroups = Number.isFinite(rawMaxG) && rawMaxG >= 1 ? Math.min(500, Math.trunc(rawMaxG)) : 4;
  const rawMaxC = Number(getSetting(db, 'default_max_coaches', String(Math.max(0, baseMaxGroups - 1))));
  const baseMaxCoaches = Number.isFinite(rawMaxC) && rawMaxC >= 0 ? Math.min(200, Math.trunc(rawMaxC)) : Math.max(0, baseMaxGroups - 1);
  const extraSlotPriceRaw = String(getSetting(db, 'extra_group_price', '') || getSetting(db, 'extra_coach_price', '') || '').trim();
  const extraSlotCents = parseFlexiblePriceCents(extraSlotPriceRaw);
  const extraSlotPeriod = normalizeExtraSlotPeriod(getSetting(db, 'extra_slot_period', 'year'));
  const rawFee = Number(getSetting(db, 'store_fee_percent', '15'));
  const storeFeePercent = Number.isFinite(rawFee) ? Math.min(100, Math.max(0, Math.round(rawFee * 100) / 100)) : 15;
  const extraGroupPriceRaw = extraSlotPriceRaw;
  const extraCoachPriceRaw = extraSlotPriceRaw;
  const extraGroupCents = extraSlotCents;
  const extraCoachCents = extraSlotCents;
  const ibanHolder = String(getSetting(db, 'iban_holder', '') || '').trim().slice(0, 70);
  const ibanNumber = normalizeIban(getSetting(db, 'iban_number', ''));
  const ibanBic = String(getSetting(db, 'iban_bic', '') || '').replace(/\s+/g, '').toUpperCase().slice(0, 11);
  const ibanWebhookSecret = String(getSetting(db, 'iban_webhook_secret', '') || '').trim();
  const ibanReady = Boolean(ibanHolder && ibanNumber && isValidIbanChecksum(ibanNumber));
  return {
    baseMaxSlots: baseMaxGroups,
    baseMaxGroups,
    baseMaxCoaches,
    extraSlotPriceRaw,
    extraSlotCents,
    extraSlotPeriod,
    storeFeePercent,
    extraGroupPriceRaw,
    extraCoachPriceRaw,
    extraGroupCents,
    extraCoachCents,
    ibanHolder,
    ibanNumber,
    ibanFormatted: formatIbanDisplay(ibanNumber),
    ibanBic,
    ibanWebhookSecret,
    ibanReady
  };
}

function sanitizeOwnerGiftNotice(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const id = String(raw.id || '').trim().slice(0, 64);
  if (!id) return null;
  return {
    id,
    days: Math.max(1, Math.min(365, Math.trunc(Number(raw.days || 30)))),
    expiresAt: Math.max(0, Number(raw.expiresAt || 0)),
    note: String(raw.note || '').trim().slice(0, 400),
    createdAt: Math.max(0, Number(raw.createdAt || 0))
  };
}

export function getAdminQuotaRecord(db, adminId) {
  const fallback = {
    extraGroups: 0,
    extraCoaches: 0,
    storeTier: 0,
    storePlatform: '',
    storeProductId: '',
    planCycle: '',
    storeStartedAt: 0,
    storeLastPaidAt: 0,
    storeExpiresAt: 0,
    storeAutoRenewing: true,
    firstPaidAt: 0,
    lastPaidAt: 0,
    paidSource: '',
    giftedMonthsCount: 0,
    lastGiftedAt: 0,
    lastGiftNotice: null,
    lastUnlockedAt: 0,
    lastUnlockedKind: '',
    lastUnlockedMax: 0,
    lastUnlockedOrder: ''
  };
  if (!adminId) return fallback;
  const raw = getSetting(db, 'quota:' + adminId, '');
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw);
    return {
      extraGroups: Math.max(0, Math.trunc(Number(parsed?.extraGroups || 0))),
      extraCoaches: Math.max(0, Math.trunc(Number(parsed?.extraCoaches || 0))),
      storeTier: Math.max(0, Math.trunc(Number(parsed?.storeTier || 0))),
      storePlatform: String(parsed?.storePlatform || '').slice(0, 20),
      storeProductId: String(parsed?.storeProductId || '').slice(0, 140),
      planCycle: String(parsed?.planCycle || '').slice(0, 20),
      storeStartedAt: Number(parsed?.storeStartedAt || 0),
      storeLastPaidAt: Number(parsed?.storeLastPaidAt || 0),
      storeExpiresAt: Number(parsed?.storeExpiresAt || 0),
      storeAutoRenewing: parsed?.storeAutoRenewing === undefined ? true : Boolean(parsed.storeAutoRenewing),
      firstPaidAt: Number(parsed?.firstPaidAt || 0),
      lastPaidAt: Number(parsed?.lastPaidAt || 0),
      paidSource: String(parsed?.paidSource || '').slice(0, 30),
      giftedMonthsCount: Math.max(0, Math.trunc(Number(parsed?.giftedMonthsCount || 0))),
      lastGiftedAt: Number(parsed?.lastGiftedAt || 0),
      lastGiftNotice: sanitizeOwnerGiftNotice(parsed?.lastGiftNotice),
      lastUnlockedAt: Number(parsed?.lastUnlockedAt || 0),
      lastUnlockedKind: String(parsed?.lastUnlockedKind || ''),
      lastUnlockedMax: Number(parsed?.lastUnlockedMax || 0),
      lastUnlockedOrder: String(parsed?.lastUnlockedOrder || '')
    };
  } catch {
    return fallback;
  }
}

export function saveAdminQuotaRecord(db, adminId, rec) {
  if (!adminId) return;
  const clean = {
    extraGroups: Math.max(0, Math.trunc(Number(rec?.extraGroups || 0))),
    extraCoaches: Math.max(0, Math.trunc(Number(rec?.extraCoaches || 0))),
    storeTier: Math.max(0, Math.trunc(Number(rec?.storeTier || 0))),
    storePlatform: String(rec?.storePlatform || '').slice(0, 20),
    storeProductId: String(rec?.storeProductId || '').slice(0, 140),
    planCycle: String(rec?.planCycle || '').slice(0, 20),
    storeStartedAt: Number(rec?.storeStartedAt || 0),
    storeLastPaidAt: Number(rec?.storeLastPaidAt || 0),
    storeExpiresAt: Number(rec?.storeExpiresAt || 0),
    storeAutoRenewing: rec?.storeAutoRenewing === undefined ? true : Boolean(rec.storeAutoRenewing),
    firstPaidAt: Number(rec?.firstPaidAt || 0),
    lastPaidAt: Number(rec?.lastPaidAt || 0),
    paidSource: String(rec?.paidSource || '').slice(0, 30),
    giftedMonthsCount: Math.max(0, Math.trunc(Number(rec?.giftedMonthsCount || 0))),
    lastGiftedAt: Number(rec?.lastGiftedAt || 0),
    lastGiftNotice: sanitizeOwnerGiftNotice(rec?.lastGiftNotice),
    lastUnlockedAt: Number(rec?.lastUnlockedAt || 0),
    lastUnlockedKind: String(rec?.lastUnlockedKind || ''),
    lastUnlockedMax: Number(rec?.lastUnlockedMax || 0),
    lastUnlockedOrder: String(rec?.lastUnlockedOrder || '')
  };
  setSetting(db, 'quota:' + adminId, JSON.stringify(clean));
  return clean;
}

export function getAdminUsage(db, adminId) {
  if (!adminId) return { groupsUsed: 0, coachesUsed: 0 };
  const groupsUsed = Number(db.prepare('SELECT COUNT(*) AS n FROM groups WHERE owner_id = ?').get(adminId)?.n || 0);
  const coachesUsed = Number(
    db.prepare(`
      SELECT COUNT(DISTINCT m.user_id) AS n
      FROM memberships m
      JOIN groups g ON g.id = m.group_id
      WHERE g.owner_id = ? AND m.role = 'assistant' AND m.user_id != ?
    `).get(adminId, adminId)?.n || 0
  );
  return { groupsUsed, coachesUsed };
}

export function isExistingAssistantOfOwner(db, ownerId, candidateUserId) {
  if (!ownerId || !candidateUserId) return false;
  if (ownerId === candidateUserId) return true;
  return Boolean(
    db.prepare(`
      SELECT 1
      FROM memberships m
      JOIN groups g ON g.id = m.group_id
      WHERE g.owner_id = ? AND m.role = 'assistant' AND m.user_id = ?
      LIMIT 1
    `).get(ownerId, candidateUserId)
  );
}

export function listAllAddonOrders(db) {
  const rows = db.prepare("SELECT key, value FROM platform_settings WHERE key LIKE 'addon_order:%'").all();
  const out = [];
  for (const r of rows) {
    try {
      const o = JSON.parse(r.value);
      if (o && o.code) out.push(o);
    } catch {}
  }
  out.sort((a, b) => {
    const aOpen = a.status !== 'paid' && a.status !== 'cancelled' ? 1 : 0;
    const bOpen = b.status !== 'paid' && b.status !== 'cancelled' ? 1 : 0;
    if (aOpen !== bOpen) return bOpen - aOpen;
    return Number(b.createdAt || 0) - Number(a.createdAt || 0);
  });
  return out;
}

export function getAdminQuotaStatus(db, adminId) {
  const cfg = getQuotaConfig(db);
  const rec = getAdminQuotaRecord(db, adminId);
  const usage = getAdminUsage(db, adminId);
  const extraSlots = Math.max(rec.extraGroups, rec.extraCoaches);
  const maxGroups = cfg.baseMaxGroups + extraSlots;
  const maxCoaches = cfg.baseMaxCoaches + extraSlots;
  const paymentContact = getSetting(db, 'payment_contact', '');
  const activeOrders = adminId
    ? listAllAddonOrders(db)
        .filter((o) => o.userId === adminId && o.kind !== 'adfree' && o.status !== 'paid' && o.status !== 'cancelled')
        .slice(0, 6)
        .map((o) => ({
          code: o.code,
          kind: o.kind,
          qty: o.qty,
          addedSlots: Number(o.addedSlots) > 0 ? Math.trunc(Number(o.addedSlots)) : (Math.max(1, Math.trunc(Number(o.qty || 1))) * QUOTA_EXPANSION_STEP),
          mode: o.mode,
          status: o.status,
          amountCents: o.amountCents,
          amountFormatted: o.amountFormatted || formatEuroCents(o.amountCents),
          claimedAt: o.claimedAt || 0,
          createdAt: o.createdAt || 0
        }))
    : [];
  return {
    extraSlots,
    maxSlots: maxGroups,
    baseMaxSlots: cfg.baseMaxGroups,
    groupsUsed: usage.groupsUsed,
    maxGroups,
    baseMaxGroups: cfg.baseMaxGroups,
    extraGroups: extraSlots,
    coachesUsed: usage.coachesUsed,
    maxCoaches,
    baseMaxCoaches: cfg.baseMaxCoaches,
    extraCoaches: extraSlots,
    extraGroupCents: cfg.extraGroupCents,
    extraCoachCents: cfg.extraCoachCents,
    extraGroupFormatted: formatEuroCents(cfg.extraGroupCents),
    extraCoachFormatted: formatEuroCents(cfg.extraCoachCents),
    extraSlotPeriod: cfg.extraSlotPeriod,
    ibanReady: cfg.ibanReady,
    ibanHolder: cfg.ibanReady ? cfg.ibanHolder : '',
    ibanFormatted: cfg.ibanReady ? cfg.ibanFormatted : '',
    ibanBic: cfg.ibanReady ? cfg.ibanBic : '',
    paymentContact,
    storeTier: rec.storeTier || 0,
    storePlatform: rec.storePlatform || '',
    storeProductId: rec.storeProductId || '',
    storeStartedAt: rec.storeStartedAt || 0,
    storeLastPaidAt: rec.storeLastPaidAt || 0,
    storeExpiresAt: rec.storeExpiresAt || 0,
    storeAutoRenewing: rec.storeAutoRenewing !== false,
    firstPaidAt: rec.firstPaidAt || 0,
    lastPaidAt: rec.lastPaidAt || 0,
    paidSource: rec.paidSource || '',
    lastUnlockedAt: rec.lastUnlockedAt,
    lastUnlockedKind: rec.lastUnlockedKind,
    lastUnlockedMax: rec.lastUnlockedMax,
    lastUnlockedOrder: rec.lastUnlockedOrder,
    activeOrders
  };
}

function generateOrderCode(db) {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for (let attempt = 0; attempt < 25; attempt++) {
    const bytes = randomBytes(6);
    let suffix = '';
    for (let i = 0; i < 6; i++) suffix += alphabet[bytes[i] % alphabet.length];
    const code = 'ST-' + suffix;
    if (!getSetting(db, 'addon_order:' + code, '')) return code;
  }
  return 'ST-' + Date.now().toString(36).toUpperCase().slice(-6);
}

export function decorateOrderWithQr(db, order) {
  if (!order) return null;
  const cfg = getQuotaConfig(db);
  if (order.mode === 'iban' && cfg.ibanReady && order.amountCents > 0 && order.status !== 'paid' && order.status !== 'cancelled') {
    const reference = `${order.code} StepTogether`;
    const giroPayload = buildEpcGiroCodePayload({
      bic: cfg.ibanBic,
      holder: cfg.ibanHolder,
      iban: cfg.ibanNumber,
      amountCents: order.amountCents,
      reference
    });
    return {
      ...order,
      ibanHolder: cfg.ibanHolder,
      ibanNumber: cfg.ibanNumber,
      ibanFormatted: cfg.ibanFormatted,
      ibanBic: cfg.ibanBic,
      reference,
      qrSvgDataUrl: encodeQrSvgDataUrl(giroPayload)
    };
  }
  return { ...order, reference: `${order.code} StepTogether` };
}

export const QUOTA_EXPANSION_STEP = 2;

export function createOrReuseAddonOrder(db, user, { kind = 'slot', qty = 1 } = {}) {
  if (!user?.id || !['slot', 'group', 'coach', 'adfree'].includes(kind)) throw Object.assign(new Error('invalid'), { status: 400 });
  const isAdFree = kind === 'adfree';
  const cleanQty = isAdFree ? 1 : Math.max(1, Math.min(20, Math.trunc(Number(qty || 1))));
  const addedSlots = isAdFree ? 0 : cleanQty * QUOTA_EXPANSION_STEP;
  const adFreeDays = isAdFree ? 365 : 0;
  const cfg = getQuotaConfig(db);
  const legalAds = isAdFree ? getLegalAndAdsConfig(db) : null;
  const unitCents = isAdFree ? legalAds.adFreeYearCents : cfg.extraSlotCents;
  const amountCents = unitCents * cleanQty;
  const mode = cfg.ibanReady && amountCents > 0 ? 'iban' : 'request';
  const now = Date.now();
  const existing = listAllAddonOrders(db).find(
    (o) =>
      o.userId === user.id &&
      (isAdFree ? o.kind === 'adfree' : o.kind !== 'adfree') &&
      o.qty === cleanQty &&
      (isAdFree ? true : Number(o.addedSlots || o.qty * QUOTA_EXPANSION_STEP) === addedSlots) &&
      o.mode === mode &&
      o.amountCents === amountCents &&
      (o.status === 'pending' || o.status === 'requested') &&
      now - Number(o.createdAt || 0) < 24 * 3600 * 1000
  );
  if (existing) return decorateOrderWithQr(db, existing);
  const code = generateOrderCode(db);
  const order = {
    code,
    userId: user.id,
    userName: user.name || '',
    userEmail: user.email || '',
    kind,
    qty: cleanQty,
    addedSlots,
    ...(isAdFree ? { adFreeDays } : {}),
    unitCents,
    amountCents,
    amountFormatted: formatEuroCents(amountCents),
    currency: 'EUR',
    mode,
    status: mode === 'iban' ? 'pending' : 'requested',
    claimedAt: 0,
    createdAt: now,
    paidAt: 0,
    paidSource: ''
  };
  setSetting(db, 'addon_order:' + code, JSON.stringify(order));
  return decorateOrderWithQr(db, order);
}

export function getAddonOrderForUser(db, userId, code) {
  const cleanCode = String(code || '').trim().toUpperCase();
  if (!/^ST-[A-Z0-9]{6}$/.test(cleanCode)) return null;
  const raw = getSetting(db, 'addon_order:' + cleanCode, '');
  if (!raw) return null;
  try {
    const order = JSON.parse(raw);
    if (!order || order.userId !== userId) return null;
    return decorateOrderWithQr(db, order);
  } catch {
    return null;
  }
}

export function claimAddonOrderSent(db, userId, code) {
  const cleanCode = String(code || '').trim().toUpperCase();
  const raw = getSetting(db, 'addon_order:' + cleanCode, '');
  if (!raw) throw Object.assign(new Error('not_found'), { status: 404 });
  const order = JSON.parse(raw);
  if (order.userId !== userId) throw Object.assign(new Error('forbidden'), { status: 403 });
  if (order.status !== 'paid' && order.status !== 'cancelled') {
    order.claimedAt = Date.now();
    setSetting(db, 'addon_order:' + cleanCode, JSON.stringify(order));
  }
  return decorateOrderWithQr(db, order);
}

export function cancelAddonOrder(db, code) {
  const cleanCode = String(code || '').trim().toUpperCase();
  const raw = getSetting(db, 'addon_order:' + cleanCode, '');
  if (!raw) throw Object.assign(new Error('not_found'), { status: 404 });
  const order = JSON.parse(raw);
  if (order.status === 'paid') return order;
  order.status = 'cancelled';
  order.cancelledAt = Date.now();
  setSetting(db, 'addon_order:' + cleanCode, JSON.stringify(order));
  return order;
}

export function deleteAddonOrder(db, code) {
  const cleanCode = String(code || '').trim().toUpperCase();
  if (!/^ST-[A-Z0-9_-]{4,24}$/.test(cleanCode)) {
    throw Object.assign(new Error('invalid_code'), { status: 400 });
  }
  const key = 'addon_order:' + cleanCode;
  const raw = getSetting(db, key, '');
  if (!raw) throw Object.assign(new Error('not_found'), { status: 404 });
  let order = null;
  try { order = JSON.parse(raw); } catch {}
  if (order && order.status === 'paid') {
    throw Object.assign(new Error('cannot_delete_paid'), { status: 400 });
  }
  db.prepare('DELETE FROM platform_settings WHERE key = ?').run(key);
  return { ok: true, deletedCode: cleanCode };
}

export function clearCancelledAddonOrders(db) {
  const rows = db.prepare("SELECT key, value FROM platform_settings WHERE key LIKE 'addon_order:%'").all();
  const deletedCodes = [];
  const delStmt = db.prepare('DELETE FROM platform_settings WHERE key = ?');
  for (const r of rows) {
    try {
      const o = JSON.parse(r.value);
      if (o && o.status === 'cancelled') {
        delStmt.run(r.key);
        if (o.code) deletedCodes.push(o.code);
      }
    } catch {}
  }
  return { ok: true, deletedCount: deletedCodes.length, deletedCodes };
}

export function recordOwnerManualSubscriptionMeta(db, adminId, action, now = Date.now()) {
  if (!adminId) return;
  const rec = getAdminQuotaRecord(db, adminId);
  if (action === 'month' || action === 'year' || action === 'lifetime') {
    rec.firstPaidAt = rec.firstPaidAt > 0 ? rec.firstPaidAt : now;
    rec.lastPaidAt = now;
    rec.planCycle = action === 'year' ? 'year' : action === 'lifetime' ? 'lifetime' : 'month';
    if (!rec.storePlatform || Number(rec.storeExpiresAt || 0) <= now) {
      rec.paidSource = 'owner';
    }
    saveAdminQuotaRecord(db, adminId, rec);
  }
}

export function giftAdminFreeMonth(db, {
  mode = 'single',
  userId = '',
  days = 30,
  note = '',
  now = Date.now()
} = {}) {
  const cleanMode = ['single', 'loyal_1yr', 'all_active'].includes(mode) ? mode : 'single';
  const cleanDays = Math.max(1, Math.min(365, Math.trunc(Number(days || 30))));
  const cleanNote = String(note || '').trim().slice(0, 400);
  const targetUid = String(userId || '').trim();

  const bindByUser = new Map();
  const bindRows = db.prepare("SELECT key, value FROM platform_settings WHERE key LIKE 'iap_bind:%'").all();
  for (const r of bindRows) {
    try {
      const b = JSON.parse(r.value);
      if (b && b.userId && b.kind === 'admin_sub') {
        const prev = bindByUser.get(b.userId);
        if (!prev || Number(b.expiresAtMs || 0) >= Number(prev.bind.expiresAtMs || 0)) {
          bindByUser.set(b.userId, { key: r.key, bind: b });
        }
      }
    } catch {}
  }

  const allCoaches = db.prepare(`
    SELECT u.id, u.email, u.name, u.created_at,
           s.status, s.expires_at, s.note, s.updated_at
    FROM users u
    LEFT JOIN coach_subscriptions s ON s.user_id = u.id
    WHERE u.base_role = 'coach'
    ORDER BY u.created_at ASC
  `).all();

  let matched = [];
  if (cleanMode === 'single') {
    const one = allCoaches.find((c) => c.id === targetUid);
    if (!one) throw Object.assign(new Error('not_found'), { status: 404 });
    if (one.status === 'lifetime') throw Object.assign(new Error('already_lifetime'), { status: 400 });
    matched = [one];
  } else if (cleanMode === 'loyal_1yr') {
    matched = allCoaches.filter((c) => {
      if (c.status === 'blocked' || c.status === 'lifetime') return false;
      const qRec = getAdminQuotaRecord(db, c.id);
      const bindEntry = bindByUser.get(c.id);
      const anchors = [
        Number(c.created_at || 0),
        Number(qRec.storeStartedAt || 0),
        Number(bindEntry?.bind?.startedAtMs || 0),
        Number(qRec.firstPaidAt || 0)
      ].filter((ts) => ts > 0);
      if (!anchors.length) return false;
      const earliest = Math.min(...anchors);
      return (now - earliest) >= 365 * 86400000;
    });
  } else {
    matched = allCoaches.filter((c) => {
      if (c.status === 'blocked' || c.status === 'lifetime') return false;
      if (!c.status) return true; // freshly created coach eligible for trial
      if (c.expires_at && Number(c.expires_at) <= now) return false;
      return c.status === 'active' || c.status === 'trial';
    });
  }

  const recipients = [];
  db.exec('BEGIN IMMEDIATE');
  try {
    for (const c of matched) {
      let curSub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(c.id);
      if (!curSub) {
        createInitialCoachSubscription(db, c.id);
        curSub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(c.id);
      }
      if (curSub?.status === 'lifetime') continue;
      const qRec = getAdminQuotaRecord(db, c.id);
      const bindEntry = bindByUser.get(c.id) || null;
      const prevExpiresAt = Math.max(Number(curSub?.expires_at || 0), Number(qRec.storeExpiresAt || 0));
      const baseMs = prevExpiresAt > now ? prevExpiresAt : now;
      const newExpiresAt = baseMs + cleanDays * 86400000;
      const giftId = `gift-${now.toString(36)}-${randomBytes(3).toString('hex')}`;
      const giftNotice = {
        id: giftId,
        days: cleanDays,
        expiresAt: newExpiresAt,
        note: cleanNote,
        createdAt: now
      };
      const subNote = `🎁 Подарок +${cleanDays} дн.${cleanNote ? ' · ' + cleanNote : ''}`.slice(0, 220);
      db.prepare('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)')
        .run(c.id, 'active', newExpiresAt, subNote, now);

      qRec.giftedMonthsCount = Math.max(0, Number(qRec.giftedMonthsCount || 0)) + 1;
      qRec.lastGiftedAt = now;
      if (!qRec.firstPaidAt) qRec.firstPaidAt = Number(c.created_at || 0) || now;
      if (!qRec.planCycle) qRec.planCycle = 'month';
      if (!qRec.paidSource) qRec.paidSource = 'owner';
      const prevStoreExpiryMs = Number(qRec.storeExpiresAt || bindEntry?.bind?.expiresAtMs || 0);
      if (prevStoreExpiryMs > 0) {
        qRec.storeExpiresAt = Math.max(prevStoreExpiryMs, newExpiresAt);
      }
      qRec.lastGiftNotice = giftNotice;
      saveAdminQuotaRecord(db, c.id, qRec);

      if (bindEntry?.bind) {
        const updatedBind = {
          ...bindEntry.bind,
          expiresAtMs: Math.max(Number(bindEntry.bind.expiresAtMs || 0), newExpiresAt),
          updatedAt: now
        };
        setSetting(db, bindEntry.key, JSON.stringify(updatedBind));
      }

      recipients.push({
        userId: c.id,
        name: c.name,
        email: c.email,
        prevExpiresAt,
        newExpiresAt,
        giftedMonthsCount: qRec.giftedMonthsCount,
        giftNotice,
        storePlatform: qRec.storePlatform || bindEntry?.bind?.platform || '',
        storeProductId: qRec.storeProductId || bindEntry?.bind?.productId || '',
        purchaseToken: bindEntry?.bind?.purchaseToken || '',
        prevStoreExpiryMs
      });
    }
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return {
    ok: true,
    mode: cleanMode,
    days: cleanDays,
    giftedCount: recipients.length,
    recipients
  };
}

export function getOwnerAdminBroadcast(db) {
  const raw = getSetting(db, 'owner_admin_broadcast', '');
  if (!raw) return { id: '', title: '', text: '', active: false, updatedAt: 0 };
  try {
    const p = JSON.parse(raw);
    return {
      id: String(p?.id || ''),
      title: String(p?.title || '').slice(0, 140),
      text: String(p?.text || '').slice(0, 600),
      active: Boolean(p?.active && (p?.text || p?.title)),
      updatedAt: Number(p?.updatedAt || 0)
    };
  } catch {
    return { id: '', title: '', text: '', active: false, updatedAt: 0 };
  }
}

export function saveOwnerAdminBroadcast(db, { title = '', text = '', active = true } = {}) {
  const cleanTitle = String(title || '').trim().slice(0, 140);
  const cleanText = String(text || '').trim().slice(0, 600);
  const isAct = Boolean(active && (cleanTitle || cleanText));
  const now = Date.now();
  const rec = {
    id: isAct ? ('obc-' + now.toString(36)) : '',
    title: cleanTitle,
    text: cleanText,
    active: isAct,
    updatedAt: now
  };
  setSetting(db, 'owner_admin_broadcast', JSON.stringify(rec));
  return rec;
}

export function fulfillAddonOrder(db, code, source = 'webhook') {
  const cleanCode = String(code || '').trim().toUpperCase();
  const raw = getSetting(db, 'addon_order:' + cleanCode, '');
  if (!raw) throw Object.assign(new Error('not_found'), { status: 404 });
  const order = JSON.parse(raw);
  if (order.kind === 'adfree') {
    if (order.status === 'paid') {
      return { ok: true, alreadyPaid: true, kind: 'adfree', order, adFree: getUserAdFreeRecord(db, order.userId) };
    }
    const now = Date.now();
    const adFree = grantUserAdFreeDays(db, order.userId, {
      days: Number(order.adFreeDays) > 0 ? Number(order.adFreeDays) : 365,
      source,
      orderCode: cleanCode
    });
    order.status = 'paid';
    order.paidAt = now;
    order.paidSource = source;
    setSetting(db, 'addon_order:' + cleanCode, JSON.stringify(order));
    return {
      ok: true,
      alreadyPaid: false,
      userId: order.userId,
      kind: 'adfree',
      qty: 1,
      untilMs: adFree.untilMs,
      order,
      adFree
    };
  }
  if (order.status === 'paid') {
    return { ok: true, alreadyPaid: true, order, quota: getAdminQuotaStatus(db, order.userId) };
  }
  const now = Date.now();
  const rec = getAdminQuotaRecord(db, order.userId);
  const cfg = getQuotaConfig(db);
  const qty = Math.max(1, Math.trunc(Number(order.qty || 1)));
  const addedSlots = Number(order.addedSlots) > 0 ? Math.trunc(Number(order.addedSlots)) : (qty * QUOTA_EXPANSION_STEP);
  const nextExtra = Math.max(rec.extraGroups, rec.extraCoaches) + addedSlots;
  rec.extraGroups = nextExtra;
  rec.extraCoaches = nextExtra;
  rec.firstPaidAt = rec.firstPaidAt > 0 ? rec.firstPaidAt : now;
  rec.lastPaidAt = now;
  if (!rec.storePlatform || Number(rec.storeExpiresAt || 0) <= now) {
    rec.paidSource = (source === 'iban_webhook' || order.mode === 'iban') ? 'iban' : 'owner';
  }
  rec.lastUnlockedMax = order.kind === 'coach'
    ? (cfg.baseMaxCoaches + nextExtra)
    : (cfg.baseMaxGroups + nextExtra);
  rec.lastUnlockedAt = now;
  rec.lastUnlockedKind = order.kind === 'coach' ? 'coach' : 'group';
  rec.lastUnlockedOrder = cleanCode;
  saveAdminQuotaRecord(db, order.userId, rec);

  order.status = 'paid';
  order.paidAt = now;
  order.paidSource = source;
  order.addedSlots = addedSlots;
  setSetting(db, 'addon_order:' + cleanCode, JSON.stringify(order));
  return {
    ok: true,
    alreadyPaid: false,
    userId: order.userId,
    kind: order.kind,
    qty,
    addedSlots,
    newMax: rec.lastUnlockedMax,
    order,
    quota: getAdminQuotaStatus(db, order.userId)
  };
}

export function adjustAdminQuotaManual(db, adminId, { kind = 'slot', delta } = {}) {
  if (!adminId || !['slot', 'group', 'coach'].includes(kind)) throw Object.assign(new Error('invalid'), { status: 400 });
  const d = Math.trunc(Number(delta || 0));
  if (!d) throw Object.assign(new Error('invalid'), { status: 400 });
  const rec = getAdminQuotaRecord(db, adminId);
  const cfg = getQuotaConfig(db);
  const now = Date.now();
  const nextExtra = Math.max(0, Math.max(rec.extraGroups, rec.extraCoaches) + d);
  rec.extraGroups = nextExtra;
  rec.extraCoaches = nextExtra;
  const notifyKind = kind === 'coach' ? 'coach' : 'group';
  const nextMax = notifyKind === 'coach' ? (cfg.baseMaxCoaches + nextExtra) : (cfg.baseMaxGroups + nextExtra);
  if (d > 0) {
    rec.lastUnlockedAt = now;
    rec.lastUnlockedKind = notifyKind;
    rec.lastUnlockedMax = nextMax;
    rec.lastUnlockedOrder = 'OWNER-' + now;
  }
  saveAdminQuotaRecord(db, adminId, rec);
  return {
    ok: true,
    unlocked: d > 0,
    userId: adminId,
    kind: notifyKind,
    qty: Math.abs(d),
    newMax: nextMax,
    quota: getAdminQuotaStatus(db, adminId)
  };
}

export function processIncomingBankTransactions(db, payload) {
  const rawList = Array.isArray(payload)
    ? payload
    : Array.isArray(payload?.transactions)
      ? payload.transactions
      : Array.isArray(payload?.booked)
        ? payload.booked
        : payload && typeof payload === 'object'
          ? [payload]
          : [];
  const unlocked = [];
  for (const tx of rawList) {
    if (!tx || typeof tx !== 'object') continue;
    const textParts = [
      tx.reference,
      tx.purpose,
      tx.remittanceInformation,
      tx.remittanceInformationUnstructured,
      Array.isArray(tx.remittanceInformationUnstructuredArray) ? tx.remittanceInformationUnstructuredArray.join(' ') : '',
      tx.description,
      tx.subject,
      tx.text,
      tx.message
    ].filter(Boolean).join(' ').toUpperCase();
    if (!textParts) continue;
    const rawAmt = tx.amount?.amount ?? tx.transactionAmount?.amount ?? tx.amount ?? tx.value ?? '';
    const amtCents = typeof tx.amountCents === 'number' ? Math.round(tx.amountCents) : parseEuroPriceCents(String(rawAmt));
    const codeMatches = [...textParts.matchAll(/\bST[-\s]?([A-Z2-9]{6})\b/g)];
    for (const m of codeMatches) {
      const code = 'ST-' + m[1];
      const rawOrder = getSetting(db, 'addon_order:' + code, '');
      if (!rawOrder) continue;
      let order;
      try { order = JSON.parse(rawOrder); } catch { continue; }
      if (!order || order.status === 'paid' || order.status === 'cancelled') continue;
      if (order.amountCents > 0 && amtCents < order.amountCents) continue;
      const res = fulfillAddonOrder(db, code, 'iban_webhook');
      if (res.ok && !res.alreadyPaid) unlocked.push(res);
    }
  }
  return unlocked;
}

export function createInitialCoachSubscription(db, userId) {
  const daysRaw = Number(getSetting(db, 'default_trial_days', '14'));
  const days = Number.isFinite(daysRaw) && daysRaw >= 0 ? daysRaw : 14;
  const now = Date.now();
  if (days === 0) {
    db.prepare('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)')
      .run(userId, 'blocked', now, 'Ожидает оплаты', now);
  } else {
    const expires = now + Math.round(days * 86400 * 1000);
    db.prepare('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)')
      .run(userId, 'trial', expires, `Пробный период (${days} дн.)`, now);
  }
}

export function transferAdminOwnership(db, {
  fromUserId,
  toUserId,
  stayAsCoach = true,
  computeAgeFn = null
} = {}) {
  const srcUser = db.prepare('SELECT * FROM users WHERE id = ?').get(String(fromUserId || '').trim());
  if (!srcUser || srcUser.base_role !== 'coach') {
    throw Object.assign(new Error('not_found'), { status: 404 });
  }
  const dstUser = db.prepare('SELECT * FROM users WHERE id = ?').get(String(toUserId || '').trim());
  if (!dstUser || String(dstUser.email || '').endsWith('@invite.local')) {
    throw Object.assign(new Error('target_not_found'), { status: 404 });
  }
  if (dstUser.id === srcUser.id) {
    throw Object.assign(new Error('same_user'), { status: 400 });
  }

  let dstPrefs = {};
  try {
    const rawDstPrefs = db.prepare('SELECT value FROM preferences WHERE user_id = ?').get(dstUser.id)?.value;
    dstPrefs = rawDstPrefs ? JSON.parse(rawDstPrefs) : {};
  } catch { dstPrefs = {}; }

  if (typeof computeAgeFn === 'function') {
    const candBirth = dstPrefs?.coachProfile?.birthDate || dstPrefs?.parentProfile?.birthDate || dstPrefs?.studentProfile?.birthDate || '';
    if (candBirth) {
      const age = computeAgeFn(candBirth);
      if (age !== null && age < 18) {
        throw Object.assign(new Error('adult_18_required'), { status: 400 });
      }
    }
  }

  // Ensure source subscription row exists BEFORE transaction so NO fresh 14-day trial can ever be minted
  let srcSub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(srcUser.id);
  if (!srcSub) {
    createInitialCoachSubscription(db, srcUser.id);
    srcSub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(srcUser.id);
  }
  const dstSub = dstUser.base_role === 'coach'
    ? db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(dstUser.id)
    : null;

  const srcQuota = getAdminQuotaRecord(db, srcUser.id);
  const dstQuota = getAdminQuotaRecord(db, dstUser.id);
  const srcAdsOff = isAdminAdsDisabled(db, srcUser.id);
  const dstAdsOff = isAdminAdsDisabled(db, dstUser.id);
  const ownedGroups = db.prepare('SELECT id, name FROM groups WHERE owner_id = ?').all(srcUser.id);
  const now = Date.now();

  const coachPermsJson = JSON.stringify({
    createEvents: true,
    editOwn: true,
    editAll: true,
    inviteParents: true,
    inviteStudents: true,
    managePayments: true,
    manageAttendance: true,
    viewParentPhones: true,
    deleteGroups: false
  });

  db.exec('BEGIN IMMEDIATE');
  try {
    // 1. Transfer all owned groups to new Administrator
    db.prepare('UPDATE groups SET owner_id = ? WHERE owner_id = ?').run(dstUser.id, srcUser.id);

    // 2. Remove redundant assistant memberships of dstUser inside groups they now own
    for (const g of ownedGroups) {
      db.prepare("DELETE FROM memberships WHERE user_id = ? AND group_id = ? AND role = 'assistant'").run(dstUser.id, g.id);
    }

    // 3. Promote dstUser to base_role = 'coach' and ensure coachProfile is populated
    db.prepare("UPDATE users SET base_role = 'coach' WHERE id = ?").run(dstUser.id);
    if (!dstPrefs.coachProfile || !dstPrefs.coachProfile.firstName) {
      const srcProf = dstPrefs.parentProfile || dstPrefs.studentProfile || {};
      const parts = String(dstUser.name || '').trim().split(/\s+/).filter(Boolean);
      dstPrefs.coachProfile = {
        ...(dstPrefs.coachProfile || {}),
        firstName: srcProf.firstName || parts[0] || dstUser.name,
        lastName: srcProf.lastName || (parts.length > 1 ? parts.slice(1).join(' ') : ''),
        phone: srcProf.phone || dstPrefs.phone || '',
        birthDate: srcProf.birthDate || '',
        shareBirthday: Boolean(srcProf.shareBirthday)
      };
      db.prepare('INSERT INTO preferences(user_id, value) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET value = excluded.value')
        .run(dstUser.id, JSON.stringify(dstPrefs));
    }

    // 4. Demote previous Admin to 'member' and optionally keep them as Coach in transferred groups
    db.prepare("UPDATE users SET base_role = 'member' WHERE id = ?").run(srcUser.id);
    for (const g of ownedGroups) {
      db.prepare("DELETE FROM memberships WHERE user_id = ? AND group_id = ? AND role = 'assistant'").run(srcUser.id, g.id);
      if (stayAsCoach) {
        db.prepare('INSERT OR IGNORE INTO memberships(id, user_id, group_id, role, child, permissions, details) VALUES (?, ?, ?, ?, ?, ?, ?)')
          .run(randomUUID(), srcUser.id, g.id, 'assistant', '', coachPermsJson, '{}');
      }
    }

    // 5. Carry over exact subscription balance (NEVER grant a new 14-day free trial!)
    let finalStatus = srcSub.status;
    let finalExpires = srcSub.expires_at;
    if (dstSub) {
      if (srcSub.status === 'lifetime' || dstSub.status === 'lifetime') {
        finalStatus = 'lifetime';
        finalExpires = null;
      } else if (srcSub.status === 'active' || dstSub.status === 'active') {
        finalStatus = 'active';
        const sExp = srcSub.status === 'active' ? Number(srcSub.expires_at || 0) : 0;
        const dExp = dstSub.status === 'active' ? Number(dstSub.expires_at || 0) : 0;
        finalExpires = Math.max(sExp, dExp) || srcSub.expires_at;
      } else if (srcSub.status === 'blocked' && dstSub.status === 'blocked') {
        finalStatus = 'blocked';
        finalExpires = Math.max(Number(srcSub.expires_at || 0), Number(dstSub.expires_at || 0)) || now;
      } else {
        finalStatus = srcSub.status === 'blocked' ? dstSub.status : srcSub.status;
        finalExpires = Math.max(Number(srcSub.expires_at || 0), Number(dstSub.expires_at || 0)) || srcSub.expires_at;
      }
    }
    const transferNote = `${srcSub.note ? srcSub.note + ' · ' : ''}Передано от ${srcUser.name}`.slice(0, 220);
    db.prepare('INSERT OR REPLACE INTO coach_subscriptions(user_id, status, expires_at, note, updated_at) VALUES (?, ?, ?, ?, ?)')
      .run(dstUser.id, finalStatus, finalExpires, transferNote, now);
    db.prepare('DELETE FROM coach_subscriptions WHERE user_id = ?').run(srcUser.id);

    // 6. Transfer extra +2/+2 packages, store subscription tier & quota orders
    const mergedExtraGroups = Math.max(0, dstQuota.extraGroups + srcQuota.extraGroups);
    const mergedExtraCoaches = Math.max(0, dstQuota.extraCoaches + srcQuota.extraCoaches);
    const mergedStoreTier = Math.max(0, Number(dstQuota.storeTier || 0) + Number(srcQuota.storeTier || 0));
    if (mergedExtraGroups > 0 || mergedExtraCoaches > 0 || mergedStoreTier > 0 || srcQuota.firstPaidAt > 0 || srcQuota.storeStartedAt > 0) {
      const sFirst = Number(srcQuota.firstPaidAt || 0);
      const dFirst = Number(dstQuota.firstPaidAt || 0);
      const mergedFirstPaid = (sFirst > 0 && dFirst > 0) ? Math.min(sFirst, dFirst) : (sFirst || dFirst || 0);
      saveAdminQuotaRecord(db, dstUser.id, {
        ...dstQuota,
        extraGroups: mergedExtraGroups,
        extraCoaches: mergedExtraCoaches,
        storeTier: mergedStoreTier,
        storePlatform: srcQuota.storePlatform || dstQuota.storePlatform || '',
        storeProductId: srcQuota.storeProductId || dstQuota.storeProductId || '',
        planCycle: srcQuota.planCycle || dstQuota.planCycle || '',
        storeStartedAt: Number(srcQuota.storeStartedAt || dstQuota.storeStartedAt || 0),
        storeLastPaidAt: Math.max(Number(srcQuota.storeLastPaidAt || 0), Number(dstQuota.storeLastPaidAt || 0)),
        storeExpiresAt: Math.max(Number(srcQuota.storeExpiresAt || 0), Number(dstQuota.storeExpiresAt || 0)),
        storeAutoRenewing: srcQuota.storePlatform ? srcQuota.storeAutoRenewing : dstQuota.storeAutoRenewing,
        firstPaidAt: mergedFirstPaid,
        lastPaidAt: Math.max(Number(srcQuota.lastPaidAt || 0), Number(dstQuota.lastPaidAt || 0)),
        paidSource: srcQuota.paidSource || dstQuota.paidSource || '',
        giftedMonthsCount: Math.max(0, Number(dstQuota.giftedMonthsCount || 0) + Number(srcQuota.giftedMonthsCount || 0)),
        lastGiftedAt: Math.max(Number(srcQuota.lastGiftedAt || 0), Number(dstQuota.lastGiftedAt || 0)),
        lastGiftNotice: srcQuota.lastGiftNotice || dstQuota.lastGiftNotice || null,
        lastUnlockedAt: srcQuota.lastUnlockedAt || dstQuota.lastUnlockedAt || now
      });
    }
    db.prepare('DELETE FROM platform_settings WHERE key = ?').run('quota:' + srcUser.id);

    const bindRows = db.prepare("SELECT key, value FROM platform_settings WHERE key LIKE 'iap_bind:%'").all();
    for (const r of bindRows) {
      try {
        const bObj = JSON.parse(r.value);
        if (bObj && bObj.userId === srcUser.id && bObj.kind === 'admin_sub') {
          bObj.userId = dstUser.id;
          setSetting(db, r.key, JSON.stringify(bObj));
        }
      } catch {}
    }

    const orderRows = db.prepare("SELECT key, value FROM platform_settings WHERE key LIKE 'addon_order:%'").all();
    for (const r of orderRows) {
      try {
        const o = JSON.parse(r.value);
        if (o && o.userId === srcUser.id && o.kind !== 'adfree') {
          o.userId = dstUser.id;
          o.userName = dstUser.name;
          o.userEmail = dstUser.email;
          setSetting(db, r.key, JSON.stringify(o));
        }
      } catch {}
    }

    // 7. Transfer VIP ad-free group flag if enabled
    if (srcAdsOff || dstAdsOff) {
      setAdminAdsDisabled(db, dstUser.id, true);
    }
    db.prepare('DELETE FROM platform_settings WHERE key = ?').run('admin_ads_off:' + srcUser.id);

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return {
    ok: true,
    fromUser: { id: srcUser.id, name: srcUser.name, email: srcUser.email },
    toUser: { id: dstUser.id, name: dstUser.name, email: dstUser.email },
    movedGroupIds: ownedGroups.map((g) => g.id),
    movedGroupsCount: ownedGroups.length,
    stayAsCoach: Boolean(stayAsCoach)
  };
}

const BUILTIN_OWNER_APP_ID = 'steptogether';
const ALLOWED_APP_ACCENTS = new Set(['#6366f1', '#10b981', '#0ea5e9', '#f59e0b', '#ec4899', '#8b5cf6']);

function sanitizeOwnerAppUrl(raw) {
  const s = String(raw || '').trim().slice(0, 400);
  if (!s) return '';
  if (s.startsWith('/') && !s.startsWith('//')) return s;
  try {
    const u = new URL(/^https?:\/\//i.test(s) ? s : 'https://' + s);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return '';
    return u.href;
  } catch {
    return '';
  }
}

function readRawOwnerAppsList(db) {
  const raw = getSetting(db, 'owner_apps_registry', '[]');
  let parsed = [];
  try { parsed = JSON.parse(raw); } catch { parsed = []; }
  if (!Array.isArray(parsed)) return [];
  const seen = new Set([BUILTIN_OWNER_APP_ID]);
  const out = [];
  for (const item of parsed) {
    if (!item || typeof item !== 'object') continue;
    const id = String(item.id || '').trim().replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48);
    const name = String(item.name || '').trim().slice(0, 80);
    if (!id || !name || seen.has(id)) continue;
    seen.add(id);
    const accent = String(item.accentColor || '').trim().toLowerCase();
    out.push({
      id,
      name,
      subtitle: String(item.subtitle || '').trim().slice(0, 160),
      panelUrl: sanitizeOwnerAppUrl(item.panelUrl),
      appUrl: sanitizeOwnerAppUrl(item.appUrl),
      iconUrl: sanitizeOwnerAppUrl(item.iconUrl),
      accentColor: ALLOWED_APP_ACCENTS.has(accent) ? accent : '#0ea5e9',
      createdAt: Number(item.createdAt || 0) || Date.now(),
      updatedAt: Number(item.updatedAt || 0) || Date.now()
    });
    if (out.length >= 30) break;
  }
  return out;
}

export function getOwnerAppsRegistry(db) {
  const customApps = readRawOwnerAppsList(db);
  const canonicalIds = [BUILTIN_OWNER_APP_ID, ...customApps.map((a) => a.id)];
  const desktopOrder = normalizeOwnerOrder(getSetting(db, 'owner_apps_order_desktop', ''), canonicalIds);
  const mobileOrder = normalizeOwnerOrder(getSetting(db, 'owner_apps_order_mobile', ''), canonicalIds);
  return {
    apps: customApps,
    order: {
      desktop: desktopOrder,
      mobile: mobileOrder
    }
  };
}

export function saveOwnerAppEntry(db, input = {}) {
  const name = String(input.name || '').trim().slice(0, 80);
  if (!name) {
    throw Object.assign(new Error('app_name_required'), { status: 400 });
  }
  const list = readRawOwnerAppsList(db);
  let targetId = String(input.id || '').trim().replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48);
  if (targetId === BUILTIN_OWNER_APP_ID) {
    throw Object.assign(new Error('builtin_app_protected'), { status: 400 });
  }
  const now = Date.now();
  const accent = String(input.accentColor || '').trim().toLowerCase();
  const cleanAccent = ALLOWED_APP_ACCENTS.has(accent) ? accent : '#0ea5e9';
  const existingIdx = targetId ? list.findIndex((a) => a.id === targetId) : -1;
  if (existingIdx >= 0) {
    list[existingIdx] = {
      ...list[existingIdx],
      name,
      subtitle: String(input.subtitle || '').trim().slice(0, 160),
      panelUrl: sanitizeOwnerAppUrl(input.panelUrl),
      appUrl: sanitizeOwnerAppUrl(input.appUrl),
      iconUrl: sanitizeOwnerAppUrl(input.iconUrl),
      accentColor: cleanAccent,
      updatedAt: now
    };
  } else {
    if (list.length >= 30) {
      throw Object.assign(new Error('apps_limit_reached'), { status: 400 });
    }
    targetId = 'app_' + randomBytes(5).toString('hex');
    list.push({
      id: targetId,
      name,
      subtitle: String(input.subtitle || '').trim().slice(0, 160),
      panelUrl: sanitizeOwnerAppUrl(input.panelUrl),
      appUrl: sanitizeOwnerAppUrl(input.appUrl),
      iconUrl: sanitizeOwnerAppUrl(input.iconUrl),
      accentColor: cleanAccent,
      createdAt: now,
      updatedAt: now
    });
  }
  setSetting(db, 'owner_apps_registry', JSON.stringify(list));
  return { savedId: targetId, registry: getOwnerAppsRegistry(db) };
}

export function deleteOwnerAppEntry(db, rawId) {
  const id = String(rawId || '').trim();
  if (!id || id === BUILTIN_OWNER_APP_ID) {
    throw Object.assign(new Error('builtin_app_protected'), { status: 400 });
  }
  const list = readRawOwnerAppsList(db);
  const next = list.filter((a) => a.id !== id);
  if (next.length === list.length) {
    throw Object.assign(new Error('app_not_found'), { status: 404 });
  }
  setSetting(db, 'owner_apps_registry', JSON.stringify(next));
  const canonicalIds = [BUILTIN_OWNER_APP_ID, ...next.map((a) => a.id)];
  setSetting(db, 'owner_apps_order_desktop', JSON.stringify(normalizeOwnerOrder(getSetting(db, 'owner_apps_order_desktop', ''), canonicalIds)));
  setSetting(db, 'owner_apps_order_mobile', JSON.stringify(normalizeOwnerOrder(getSetting(db, 'owner_apps_order_mobile', ''), canonicalIds)));
  return getOwnerAppsRegistry(db);
}

export function saveOwnerAppsOrder(db, { device = 'desktop', appOrder = [] } = {}) {
  const customApps = readRawOwnerAppsList(db);
  const canonicalIds = [BUILTIN_OWNER_APP_ID, ...customApps.map((a) => a.id)];
  const cleanOrder = normalizeOwnerOrder(appOrder, canonicalIds);
  const key = device === 'mobile' ? 'owner_apps_order_mobile' : 'owner_apps_order_desktop';
  setSetting(db, key, JSON.stringify(cleanOrder));
  return getOwnerAppsRegistry(db);
}

export function getPublicSubscriptionPlan(db) {
  const daysRaw = Number(getSetting(db, 'default_trial_days', '14'));
  const qCfg = getQuotaConfig(db);
  const annualPriceLabel = getSetting(db, 'price_label', '12 € / месяц');
  const monthlyPriceLabel = getSetting(db, 'monthly_price_label', '15 € / месяц');
  return {
    trialDays: Number.isFinite(daysRaw) && daysRaw >= 0 ? daysRaw : 14,
    priceLabel: annualPriceLabel,
    annualPriceLabel,
    monthlyPriceLabel,
    baseMaxGroups: qCfg.baseMaxGroups,
    baseMaxCoaches: qCfg.baseMaxCoaches
  };
}

export function evaluateCoachSubscription(db, user) {
  if (!user || user.base_role !== 'coach') {
    return { allowed: true, status: 'free_member', expiresAt: null };
  }
  let sub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(user.id);
  if (!sub) {
    createInitialCoachSubscription(db, user.id);
    sub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(user.id);
  }
  const now = Date.now();
  const annualPriceLabel = getSetting(db, 'price_label', '12 € / месяц');
  const monthlyPriceLabel = getSetting(db, 'monthly_price_label', '15 € / месяц');
  const paymentContact = getSetting(db, 'payment_contact', '');
  const qRec = getAdminQuotaRecord(db, user.id);
  const ownerBroadcast = getOwnerAdminBroadcast(db);
  const ownerGiftNotice = qRec.lastGiftNotice || null;
  const startedAt = Number(qRec.storeStartedAt || qRec.firstPaidAt || sub.updated_at || user.created_at || 0);
  let planCycle = 'trial';
  if (sub.status === 'lifetime') {
    planCycle = 'lifetime';
  } else if (sub.status === 'active') {
    if (qRec.planCycle === 'year' || qRec.planCycle === 'month') {
      planCycle = qRec.planCycle;
    } else if (sub.expires_at && startedAt && (sub.expires_at - startedAt) > 65 * 86400000) {
      planCycle = 'year';
    } else {
      planCycle = 'month';
    }
  }
  const activePriceLabel = planCycle === 'month' ? monthlyPriceLabel : annualPriceLabel;

  if (sub.status === 'lifetime') {
    return { allowed: true, status: 'lifetime', planCycle: 'lifetime', startedAt, expiresAt: null, daysLeft: null, priceLabel: annualPriceLabel, annualPriceLabel, monthlyPriceLabel, activePriceLabel, paymentContact, ownerBroadcast, ownerGiftNotice };
  }
  if (sub.status === 'blocked') {
    return {
      allowed: false,
      status: 'blocked',
      planCycle: 'none',
      startedAt,
      expiresAt: sub.expires_at,
      daysLeft: 0,
      priceLabel: annualPriceLabel,
      annualPriceLabel,
      monthlyPriceLabel,
      activePriceLabel,
      paymentContact
    };
  }
  if (sub.expires_at && sub.expires_at <= now) {
    return {
      allowed: false,
      status: 'expired',
      planCycle: qRec.planCycle || 'none',
      startedAt,
      expiresAt: sub.expires_at,
      daysLeft: 0,
      priceLabel: annualPriceLabel,
      annualPriceLabel,
      monthlyPriceLabel,
      activePriceLabel,
      paymentContact
    };
  }
  const daysLeft = sub.expires_at ? Math.max(1, Math.ceil((sub.expires_at - now) / 86400000)) : null;
  return { allowed: true, status: sub.status, planCycle, startedAt, expiresAt: sub.expires_at, daysLeft, priceLabel: annualPriceLabel, annualPriceLabel, monthlyPriceLabel, activePriceLabel, paymentContact, ownerBroadcast, ownerGiftNotice };
}

export function recordDownload(db, kind, userAgent = '') {
  db.prepare('INSERT INTO downloads(id, kind, user_agent, created_at) VALUES (?, ?, ?, ?)')
    .run(randomUUID(), kind, String(userAgent || '').slice(0, 250), Date.now());
}

export function getOwnerDashboardData(db) {
  const now = Date.now();
  const qCfg = getQuotaConfig(db);
  const priceLabelVal = getSetting(db, 'price_label', '12 € / месяц');
  const monthlyPriceLabelVal = getSetting(db, 'monthly_price_label', '15 € / месяц');
  const basePriceCents = parseFlexiblePriceCents(priceLabelVal);
  const monthlyBaseCents = parseFlexiblePriceCents(monthlyPriceLabelVal) || basePriceCents;
  const allOrders = listAllAddonOrders(db);

  // Index active store bindings by userId for instant real-time lookup
  const adminStoreBinds = new Map();
  const bindRows = db.prepare("SELECT value FROM platform_settings WHERE key LIKE 'iap_bind:%'").all();
  for (const r of bindRows) {
    try {
      const b = JSON.parse(r.value);
      if (b && b.userId && b.kind === 'admin_sub') {
        const prev = adminStoreBinds.get(b.userId);
        if (!prev || Number(b.expiresAtMs || 0) >= Number(prev.expiresAtMs || 0)) {
          adminStoreBinds.set(b.userId, b);
        }
      }
    } catch {}
  }

  const coaches = db.prepare(`
    SELECT u.id, u.email, u.name, u.created_at,
           s.status, s.expires_at, s.note, s.updated_at
    FROM users u
    LEFT JOIN coach_subscriptions s ON s.user_id = u.id
    WHERE u.base_role = 'coach'
    ORDER BY u.created_at DESC, u.name ASC
  `).all().map(c => {
    const groupIds = db.prepare('SELECT id, name FROM groups WHERE owner_id = ?').all(c.id);
    let membersCount = 0;
    for (const g of groupIds) {
      membersCount += db.prepare('SELECT count(*) AS n FROM memberships WHERE group_id = ?').get(g.id).n;
    }
    const qRec = getAdminQuotaRecord(db, c.id);
    const qStatus = getAdminQuotaStatus(db, c.id);
    const bind = adminStoreBinds.get(c.id) || null;
    let effectiveStatus = c.status || 'trial';
    if (effectiveStatus !== 'lifetime' && effectiveStatus !== 'blocked' && c.expires_at && c.expires_at <= now) {
      effectiveStatus = 'expired';
    }

    const paidAdminOrders = allOrders.filter((o) => o.userId === c.id && o.kind !== 'adfree' && o.status === 'paid');
    const totalOrdersPaidCents = paidAdminOrders.reduce((acc, o) => acc + Math.max(0, Number(o.amountCents || 0)), 0);
    const earliestOrderPaidAt = paidAdminOrders.reduce((minTs, o) => {
      const ts = Number(o.paidAt || o.createdAt || 0);
      return ts > 0 && (minTs === 0 || ts < minTs) ? ts : minTs;
    }, 0);
    const latestOrderPaidAt = paidAdminOrders.reduce((maxTs, o) => Math.max(maxTs, Number(o.paidAt || o.createdAt || 0)), 0);

    const storePlat = qRec.storePlatform || bind?.platform || '';
    const extraSlots = Math.max(0, Number(qStatus.extraSlots || 0));
    const extraPackages = Math.ceil(extraSlots / QUOTA_EXPANSION_STEP);
    const storeTier = Math.max(0, Number(qRec.storeTier || bind?.tier || 0));
    const hasStoreHistory = Boolean(storePlat && (Number(qRec.storeExpiresAt || bind?.expiresAtMs || 0) > 0));

    let source = 'trial';
    let sourceLabel = 'Пробный период';
    if (hasStoreHistory && (effectiveStatus === 'active' || effectiveStatus === 'expired')) {
      source = storePlat === 'apple' ? 'apple' : 'google';
      sourceLabel = source === 'apple' ? 'Apple App Store' : 'Google Play';
    } else if (effectiveStatus === 'lifetime') {
      source = 'lifetime';
      sourceLabel = 'Бессрочно (от владельца)';
    } else if (effectiveStatus === 'active') {
      const isIban = qRec.paidSource === 'iban' || paidAdminOrders.some((o) => o.paidSource === 'iban_webhook' || o.mode === 'iban');
      source = isIban ? 'iban' : 'owner';
      sourceLabel = isIban ? 'Банк (GiroCode / IBAN)' : 'Включено владельцем';
    } else if (effectiveStatus === 'trial') {
      source = 'trial';
      sourceLabel = 'Пробный период';
    } else {
      source = storePlat || qRec.paidSource || 'none';
      sourceLabel = effectiveStatus === 'blocked' ? 'Отключён' : 'Срок истёк';
    }

    let startedAt = 0;
    if (source === 'google' || source === 'apple') {
      startedAt = Number(qRec.storeStartedAt || bind?.startedAtMs || qRec.firstPaidAt || c.updated_at || c.created_at || 0);
    } else if (effectiveStatus === 'active' || effectiveStatus === 'lifetime') {
      startedAt = Number(qRec.firstPaidAt || earliestOrderPaidAt || c.updated_at || c.created_at || 0);
    } else {
      startedAt = Number(c.created_at || c.updated_at || 0);
    }
    const lastPaidAt = Number(qRec.storeLastPaidAt || bind?.lastPaidAtMs || qRec.lastPaidAt || latestOrderPaidAt || c.updated_at || 0);
    const expiresAt = effectiveStatus === 'lifetime' ? null : (c.expires_at || qRec.storeExpiresAt || null);
    const autoRenewing = (source === 'google' || source === 'apple')
      ? Boolean((bind?.autoRenewing !== undefined ? bind.autoRenewing : qRec.storeAutoRenewing) !== false && effectiveStatus === 'active')
      : false;

    const feePct = (source === 'google' || source === 'apple') ? qCfg.storeFeePercent : 0;
    let planCycle = 'trial';
    let planLabel = 'Пробный (0 €)';
    if (effectiveStatus === 'lifetime') {
      planCycle = 'lifetime';
      planLabel = 'Бессрочный';
    } else if (effectiveStatus === 'active') {
      const explicitCycle = qRec.planCycle || bind?.planCycle || '';
      if (explicitCycle === 'year' || explicitCycle === 'month') {
        planCycle = explicitCycle;
      } else if (expiresAt && startedAt && (expiresAt - startedAt) > 65 * 86400000) {
        planCycle = 'year';
      } else {
        planCycle = 'month';
      }
      planLabel = planCycle === 'year' ? 'Годовой' : 'На месяц';
    } else if (effectiveStatus === 'trial') {
      planCycle = 'trial';
      planLabel = 'Пробный (0 €)';
    } else {
      planCycle = 'none';
      planLabel = effectiveStatus === 'blocked' ? 'Отключён' : 'Срок истёк';
    }

    const planBaseCents = planCycle === 'month' ? monthlyBaseCents : basePriceCents;
    let monthlyGrossCents = 0;
    let monthlyNetCents = 0;
    if (effectiveStatus === 'active') {
      if (source === 'google' || source === 'apple') {
        monthlyGrossCents = planBaseCents + (storeTier * qCfg.extraSlotCents);
        const feeCents = Math.round(monthlyGrossCents * (feePct / 100));
        monthlyNetCents = Math.max(0, monthlyGrossCents - feeCents);
      } else {
        const pkgAdd = qCfg.extraSlotPeriod === 'month' ? (extraPackages * qCfg.extraSlotCents) : 0;
        monthlyGrossCents = planBaseCents + pkgAdd;
        monthlyNetCents = monthlyGrossCents;
      }
    }

    let purchasedSummary = '';
    if (effectiveStatus === 'lifetime') {
      purchasedSummary = extraPackages > 0
        ? `Бессрочный доступ + ${extraPackages} доп. пак. (${qStatus.maxGroups} гр. / ${qStatus.maxCoaches} Coach)`
        : `Бессрочный базовый доступ (${qCfg.baseMaxGroups} гр. / ${qCfg.baseMaxCoaches} Coach)`;
    } else if (effectiveStatus === 'active') {
      const cycleTitle = planCycle === 'year' ? 'Годовой тариф' : 'Тариф На 1 месяц';
      purchasedSummary = extraPackages > 0
        ? `${cycleTitle} (${qCfg.baseMaxGroups} гр./${qCfg.baseMaxCoaches} Coach) + ${extraPackages} доп. пак. (+${extraSlots}/+${extraSlots})`
        : `${cycleTitle} (${qCfg.baseMaxGroups} гр. и ${qCfg.baseMaxCoaches} Coach)`;
    } else if (effectiveStatus === 'trial') {
      purchasedSummary = extraPackages > 0
        ? `Пробный период + ${extraPackages} доп. пак. (+${extraSlots}/+${extraSlots})`
        : `Бесплатный пробный доступ (${qCfg.baseMaxGroups} гр. и ${qCfg.baseMaxCoaches} Coach)`;
    } else {
      purchasedSummary = extraPackages > 0
        ? `Не оплачено (было +${extraPackages} доп. пак.)`
        : 'Подписка не активна';
    }

    const billingInfo = {
      source,
      sourceLabel,
      planCycle,
      planLabel,
      planBaseCents,
      planBaseFormatted: formatEuroCents(planBaseCents) || (planCycle === 'month' ? monthlyPriceLabelVal : priceLabelVal),
      productId: qRec.storeProductId || bind?.productId || '',
      storeTier,
      extraPackages,
      extraSlots,
      purchasedSummary,
      startedAt,
      lastPaidAt,
      expiresAt,
      autoRenewing,
      feePercent: feePct,
      monthlyGrossCents,
      monthlyNetCents,
      monthlyGrossFormatted: formatEuroCents(monthlyGrossCents) || '0 €',
      monthlyNetFormatted: formatEuroCents(monthlyNetCents) || '0 €',
      totalOrdersPaidCents,
      totalOrdersPaidFormatted: formatEuroCents(totalOrdersPaidCents) || '0 €'
    };

    const tenureAnchors = [
      Number(c.created_at || 0),
      Number(startedAt || 0),
      Number(qRec.firstPaidAt || 0)
    ].filter((ts) => ts > 0);
    const tenureStartAt = tenureAnchors.length ? Math.min(...tenureAnchors) : now;
    const tenureDays = Math.max(0, Math.floor((now - tenureStartAt) / 86400000));
    const isOneYearMember = tenureDays >= 365;
    const giftedMonthsCount = Math.max(0, Number(qRec.giftedMonthsCount || 0));
    const lastGiftedAt = Number(qRec.lastGiftedAt || 0);

    return {
      id: c.id,
      email: c.email,
      name: c.name,
      createdAt: c.created_at || 0,
      tenureStartAt,
      tenureDays,
      isOneYearMember,
      giftedMonthsCount,
      lastGiftedAt,
      status: effectiveStatus,
      expiresAt: c.expires_at || null,
      note: c.note || '',
      groupsCount: groupIds.length,
      maxGroups: qStatus.maxGroups,
      extraSlots: qStatus.extraSlots,
      extraGroups: qStatus.extraGroups,
      coachesCount: qStatus.coachesUsed,
      maxCoaches: qStatus.maxCoaches,
      extraCoaches: qStatus.extraCoaches,
      adsDisabled: isAdminAdsDisabled(db, c.id),
      groupNames: groupIds.map(g => g.name),
      membersCount,
      billingInfo
    };
  });

  const coachIdSet = new Set(coaches.map((c) => c.id));
  const findMemberOwnerStmt = db.prepare(`
    SELECT g.owner_id, g.name AS group_name
    FROM memberships m
    JOIN groups g ON g.id = m.group_id
    WHERE m.user_id = ?
    ORDER BY m.rowid DESC
    LIMIT 1
  `);
  const enrichedOrders = allOrders.slice(0, 200).map((o) => {
    let linkedAdminId = coachIdSet.has(o.userId) ? o.userId : '';
    let linkedGroupName = '';
    if (!linkedAdminId && o.userId) {
      const mRow = findMemberOwnerStmt.get(o.userId);
      if (mRow?.owner_id && coachIdSet.has(mRow.owner_id)) {
        linkedAdminId = mRow.owner_id;
        linkedGroupName = mRow.group_name || '';
      }
    }
    return {
      ...o,
      linkedAdminId,
      linkedGroupName
    };
  });

  const apkDownloads = db.prepare("SELECT count(*) AS n FROM downloads WHERE kind = 'apk'").get().n;
  const pwaInstalls = db.prepare("SELECT count(*) AS n FROM downloads WHERE kind = 'pwa'").get().n;
  const totalGroups = db.prepare('SELECT count(*) AS n FROM groups').get().n;
  const totalMemberships = db.prepare('SELECT count(*) AS n FROM memberships').get().n;
  const totalEvents = db.prepare('SELECT count(*) AS n FROM events').get().n;
  const totalAnnotations = db.prepare('SELECT count(*) AS n FROM annotations').get().n;
  const mediaAgg = db.prepare('SELECT count(*) AS n, COALESCE(sum(size), 0) AS bytes FROM group_media').get();

  const distCfg = getAppDistributionConfig(db);
  const paidCoachesCount = coaches.filter(c => c.status === 'active' || c.status === 'lifetime').length;
  const annualCoachesCount = coaches.filter(c => c.status === 'active' && c.billingInfo?.planCycle === 'year').length;
  const monthlyCoachesCount = coaches.filter(c => c.status === 'active' && c.billingInfo?.planCycle === 'month').length;
  const trialCoachesCount = coaches.filter(c => c.status === 'trial').length;
  const inactiveCoachesCount = coaches.filter(c => c.status === 'expired' || c.status === 'blocked').length;
  const baseSubGrossCents = coaches.reduce((sum, c) => {
    if (c.status === 'active') return sum + Math.max(0, Number(c.billingInfo?.planBaseCents ?? basePriceCents));
    if (c.status === 'lifetime') return sum + basePriceCents;
    return sum;
  }, 0);
  const baseSubFeeCents = Math.round(baseSubGrossCents * (qCfg.storeFeePercent / 100));
  const baseSubNetCents = Math.max(0, baseSubGrossCents - baseSubFeeCents);
  const totalExtraSlots = coaches.reduce((acc, c) => acc + Math.max(0, Number(c.extraSlots || 0)), 0);
  const totalExtraPackages = Math.ceil(totalExtraSlots / 2);
  const adminsWithPackages = coaches.filter(c => Number(c.extraSlots || 0) > 0).length;
  const extraPackagesCents = totalExtraPackages * qCfg.extraSlotCents;
  const extraPackagesFeeCents = Math.round(extraPackagesCents * (qCfg.storeFeePercent / 100));
  const extraPackagesNetCents = Math.max(0, extraPackagesCents - extraPackagesFeeCents);
  const legalAds = getLegalAndAdsConfig(db);
  const openOrdersCount = allOrders.filter((o) => o.status !== 'paid' && o.status !== 'cancelled').length;
  const cancelledOrdersCount = allOrders.filter((o) => o.status === 'cancelled').length;
  const adFreeRows = db.prepare("SELECT value FROM platform_settings WHERE key LIKE 'adfree:%'").all();
  let adFreeActiveUsers = 0;
  for (const r of adFreeRows) {
    try {
      const p = JSON.parse(r.value);
      if (Number(p?.untilMs || 0) > now) adFreeActiveUsers += 1;
    } catch {}
  }
  const adFreeRevenueCents = allOrders
    .filter((o) => o.kind === 'adfree' && o.status === 'paid')
    .reduce((sum, o) => sum + Math.max(0, Number(o.amountCents || 0)), 0);
  const adminsAdsDisabledCount = coaches.filter((c) => c.adsDisabled).length;
  const moderationReports = listModerationReports(db);
  const openReportsCount = moderationReports.filter((r) => r.status === 'open').length;

  return {
    stats: {
      apkDownloads,
      pwaInstalls,
      totalDownloads: apkDownloads + pwaInstalls,
      totalCoaches: coaches.length,
      paidCoaches: paidCoachesCount,
      annualCoaches: annualCoachesCount,
      monthlyCoaches: monthlyCoachesCount,
      trialCoaches: trialCoachesCount,
      inactiveCoaches: inactiveCoachesCount,
      oneYearCoaches: coaches.filter((c) => c.isOneYearMember && c.status !== 'blocked' && c.status !== 'lifetime').length,
      giftEligibleActiveCoaches: coaches.filter((c) => c.status === 'active' || c.status === 'trial').length,
      totalGiftedMonths: coaches.reduce((sum, c) => sum + Number(c.giftedMonthsCount || 0), 0),
      basePriceCents,
      monthlyBaseCents,
      storeFeePercent: qCfg.storeFeePercent,
      baseSubGrossCents,
      baseSubFeeCents,
      baseSubNetCents,
      totalExtraSlots,
      totalExtraPackages,
      adminsWithPackages,
      extraSlotCents: qCfg.extraSlotCents,
      extraSlotPeriod: qCfg.extraSlotPeriod,
      extraPackagesCents,
      extraPackagesFeeCents,
      extraPackagesNetCents,
      adFreeActiveUsers,
      adFreeRevenueCents,
      adminsAdsDisabledCount,
      adsImpressions: legalAds.impressionsTotal,
      adsClicks: legalAds.clicksTotal,
      openReportsCount,
      totalReportsCount: moderationReports.length,
      openOrdersCount,
      cancelledOrdersCount,
      totalGroups,
      totalMemberships,
      totalEvents,
      totalAnnotations,
      totalMediaFiles: Number(mediaAgg?.n || 0),
      totalMediaBytes: Number(mediaAgg?.bytes || 0)
    },
    settings: {
      defaultTrialDays: getSetting(db, 'default_trial_days', '14'),
      priceLabel: priceLabelVal,
      annualPriceLabel: priceLabelVal,
      monthlyPriceLabel: monthlyPriceLabelVal,
      storeFeePercent: String(qCfg.storeFeePercent),
      extraSlotPeriod: qCfg.extraSlotPeriod,
      paymentContact: getSetting(db, 'payment_contact', ''),
      defaultMaxSlots: String(qCfg.baseMaxGroups),
      defaultMaxGroups: String(qCfg.baseMaxGroups),
      defaultMaxCoaches: String(qCfg.baseMaxCoaches),
      mediaRetentionDays: getSetting(db, 'media_retention_days', '30'),
      extraSlotPrice: qCfg.extraSlotPriceRaw,
      extraGroupPrice: qCfg.extraGroupPriceRaw,
      extraCoachPrice: qCfg.extraCoachPriceRaw,
      ibanHolder: qCfg.ibanHolder,
      ibanNumber: qCfg.ibanFormatted || qCfg.ibanNumber,
      ibanBic: qCfg.ibanBic,
      ibanWebhookSecret: qCfg.ibanWebhookSecret,
      ibanReady: qCfg.ibanReady,
      googlePlayUrl: distCfg.googlePlayUrl,
      appleStoreUrl: distCfg.appleStoreUrl,
      macStoreUrl: distCfg.macStoreUrl,
      appleAppId: distCfg.appleAppId,
      androidSha256Fingerprints: distCfg.sha256Fingerprints.join(', ')
    },
    ownerLayout: (() => {
      const dStat = normalizeOwnerOrder(getSetting(db, 'owner_stat_order', ''), DEFAULT_OWNER_STAT_ORDER);
      const dTile = normalizeOwnerOrder(getSetting(db, 'owner_tile_order', ''), DEFAULT_OWNER_TILE_ORDER);
      const mStat = normalizeOwnerOrder(getSetting(db, 'owner_mobile_stat_order', ''), DEFAULT_OWNER_STAT_ORDER);
      const mTile = normalizeOwnerOrder(getSetting(db, 'owner_mobile_tile_order', ''), DEFAULT_OWNER_TILE_ORDER);
      return {
        statOrder: dStat,
        tileOrder: dTile,
        desktop: { statOrder: dStat, tileOrder: dTile },
        mobile: { statOrder: mStat, tileOrder: mTile }
      };
    })(),
    ownerBroadcast: getOwnerAdminBroadcast(db),
    ownerApps: getOwnerAppsRegistry(db),
    legalAds,
    moderationReports,
    addonOrders: enrichedOrders,
    coaches
  };
}
