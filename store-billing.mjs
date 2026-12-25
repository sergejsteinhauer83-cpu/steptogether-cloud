import {
  X509Certificate,
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify
} from 'node:crypto';
import {
  QUOTA_EXPANSION_STEP,
  formatEuroCents,
  getAdminQuotaRecord,
  getAdminQuotaStatus,
  getLegalAndAdsConfig,
  getQuotaConfig,
  getSetting,
  getUserAdFreeRecord,
  grantUserAdFreeDays,
  parseFlexiblePriceCents,
  saveAdminQuotaRecord,
  setSetting
} from './supabase-sync.mjs';

// Official Apple Root CA fingerprints (SHA-256, uppercase colon-separated as returned by Node X509Certificate.fingerprint256)
const APPLE_TRUSTED_ROOT_FINGERPRINTS = new Set([
  // Apple Root CA - G3 (StoreKit 2 & App Store Server Notifications V2)
  '63:34:3A:BF:B8:9A:6A:03:EB:B5:7E:9B:3F:5F:A7:BE:7C:4F:5C:75:6F:30:17:B3:A8:C4:88:C3:65:3E:91:79',
  // Apple Root CA - G2
  'C4:9A:E7:1F:B6:C4:2F:4F:2D:EA:0F:BF:5F:E3:3F:3A:D9:2A:A2:F9:C4:E3:35:04:6C:BC:2C:EC:A4:E2:29:1B'
]);

const MAX_ADMIN_TIER = 20;

function b64UrlEncode(bufOrStr) {
  const buf = Buffer.isBuffer(bufOrStr) ? bufOrStr : Buffer.from(String(bufOrStr), 'utf8');
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function b64UrlDecode(str) {
  const clean = String(str || '').trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = clean.length % 4 ? '='.repeat(4 - (clean.length % 4)) : '';
  return Buffer.from(clean + pad, 'base64');
}

function failBilling(status, code, extra = {}) {
  const err = new Error(code);
  err.status = status;
  err.code = code;
  Object.assign(err, extra);
  throw err;
}

export function normalizeStoreBillingMode(val) {
  const v = String(val || '').trim().toLowerCase();
  if (v === 'stores_only' || v === 'iban_only' || v === 'hybrid') return v;
  return 'hybrid';
}

export function ensureStoreBillingDefaults(db) {
  const defaults = [
    ['store_billing_enabled', '0'],
    ['store_billing_mode', 'hybrid'],
    ['iap_google_package', 'com.steptogether.app'],
    ['iap_google_admin_base_id', 'steptogether_admin_monthly'],
    ['iap_google_admin_tier_prefix', 'steptogether_admin_tier_'],
    ['iap_google_admin_annual_base_id', 'steptogether_admin_annual'],
    ['iap_google_admin_annual_tier_prefix', 'steptogether_admin_annual_tier_'],
    ['iap_google_adfree_id', 'steptogether_adfree_yearly'],
    ['iap_google_pubkey_b64', ''],
    ['iap_google_sa_enc', ''],
    ['iap_google_webhook_secret', randomBytes(20).toString('base64url')],
    ['iap_apple_bundle_id', 'com.steptogether.app'],
    ['iap_apple_admin_base_id', 'com.steptogether.admin.tier0'],
    ['iap_apple_admin_tier_prefix', 'com.steptogether.admin.tier'],
    ['iap_apple_admin_annual_base_id', 'com.steptogether.admin.annual.tier0'],
    ['iap_apple_admin_annual_tier_prefix', 'com.steptogether.admin.annual.tier'],
    ['iap_apple_adfree_id', 'com.steptogether.adfree.yearly'],
    ['iap_apple_issuer_id', ''],
    ['iap_apple_key_id', ''],
    ['iap_apple_p8_enc', ''],
    ['iap_apple_root_pem', ''],
    ['iap_apple_webhook_secret', randomBytes(20).toString('base64url')]
  ];
  const stmt = db.prepare('INSERT OR IGNORE INTO platform_settings(key, value) VALUES (?, ?)');
  for (const [k, v] of defaults) stmt.run(k, v);
  if (getSetting(db, 'iap_google_package', '') === 'app.nashascena.demo') {
    setSetting(db, 'iap_google_package', 'com.steptogether.app');
  }
}

export function getStoreBillingConfig(db, { decryptFn = null, includeSecrets = false } = {}) {
  const enabled = getSetting(db, 'store_billing_enabled', '0') === '1';
  const mode = normalizeStoreBillingMode(getSetting(db, 'store_billing_mode', 'hybrid'));
  let googlePackage = String(getSetting(db, 'iap_google_package', '') || getSetting(db, 'android_package_name', 'com.steptogether.app') || 'com.steptogether.app').trim().slice(0, 140);
  if (googlePackage === 'app.nashascena.demo') {
    googlePackage = 'com.steptogether.app';
    try { setSetting(db, 'iap_google_package', googlePackage); } catch {}
  }
  const googleAdminBaseId = String(getSetting(db, 'iap_google_admin_base_id', 'steptogether_admin_monthly') || 'steptogether_admin_monthly').trim().slice(0, 140);
  const googleAdminTierPrefix = String(getSetting(db, 'iap_google_admin_tier_prefix', 'steptogether_admin_tier_') || 'steptogether_admin_tier_').trim().slice(0, 120);
  const googleAdminAnnualBaseId = String(getSetting(db, 'iap_google_admin_annual_base_id', 'steptogether_admin_annual') || 'steptogether_admin_annual').trim().slice(0, 140);
  const googleAdminAnnualTierPrefix = String(getSetting(db, 'iap_google_admin_annual_tier_prefix', 'steptogether_admin_annual_tier_') || 'steptogether_admin_annual_tier_').trim().slice(0, 120);
  const googleAdFreeId = String(getSetting(db, 'iap_google_adfree_id', 'steptogether_adfree_yearly') || 'steptogether_adfree_yearly').trim().slice(0, 140);
  const googlePubKeyB64 = String(getSetting(db, 'iap_google_pubkey_b64', '') || '').trim();
  const googleSaEnc = String(getSetting(db, 'iap_google_sa_enc', '') || '').trim();
  let googleWebhookSecret = String(getSetting(db, 'iap_google_webhook_secret', '') || '').trim();
  if (!googleWebhookSecret) {
    googleWebhookSecret = randomBytes(20).toString('base64url');
    setSetting(db, 'iap_google_webhook_secret', googleWebhookSecret);
  }

  const appleBundleId = String(getSetting(db, 'iap_apple_bundle_id', 'com.steptogether.app') || 'com.steptogether.app').trim().slice(0, 140);
  const appleAdminBaseId = String(getSetting(db, 'iap_apple_admin_base_id', 'com.steptogether.admin.tier0') || 'com.steptogether.admin.tier0').trim().slice(0, 140);
  const appleAdminTierPrefix = String(getSetting(db, 'iap_apple_admin_tier_prefix', 'com.steptogether.admin.tier') || 'com.steptogether.admin.tier').trim().slice(0, 120);
  const appleAdminAnnualBaseId = String(getSetting(db, 'iap_apple_admin_annual_base_id', 'com.steptogether.admin.annual.tier0') || 'com.steptogether.admin.annual.tier0').trim().slice(0, 140);
  const appleAdminAnnualTierPrefix = String(getSetting(db, 'iap_apple_admin_annual_tier_prefix', 'com.steptogether.admin.annual.tier') || 'com.steptogether.admin.annual.tier').trim().slice(0, 120);
  const appleAdFreeId = String(getSetting(db, 'iap_apple_adfree_id', 'com.steptogether.adfree.yearly') || 'com.steptogether.adfree.yearly').trim().slice(0, 140);
  const appleIssuerId = String(getSetting(db, 'iap_apple_issuer_id', '') || '').trim().slice(0, 100);
  const appleKeyId = String(getSetting(db, 'iap_apple_key_id', '') || '').trim().slice(0, 40);
  const appleP8Enc = String(getSetting(db, 'iap_apple_p8_enc', '') || '').trim();
  const appleRootPem = String(getSetting(db, 'iap_apple_root_pem', '') || '').trim();
  let appleWebhookSecret = String(getSetting(db, 'iap_apple_webhook_secret', '') || '').trim();
  if (!appleWebhookSecret) {
    appleWebhookSecret = randomBytes(20).toString('base64url');
    setSetting(db, 'iap_apple_webhook_secret', appleWebhookSecret);
  }

  let googleSaJson = '';
  let googleSaEmail = '';
  if (googleSaEnc && typeof decryptFn === 'function') {
    try {
      googleSaJson = String(decryptFn(db, googleSaEnc) || '');
      const parsed = JSON.parse(googleSaJson);
      googleSaEmail = String(parsed?.client_email || '').trim();
    } catch {}
  }

  let applePrivateKey = '';
  if (appleP8Enc && typeof decryptFn === 'function') {
    try {
      applePrivateKey = String(decryptFn(db, appleP8Enc) || '');
    } catch {}
  }

  const googleReady = Boolean(googlePubKeyB64 || googleSaEnc);
  const appleReady = Boolean(appleBundleId && (appleP8Enc || appleRootPem || enabled));

  const out = {
    enabled,
    mode,
    googleReady,
    appleReady,
    googlePackage,
    googleAdminBaseId,
    googleAdminTierPrefix,
    googleAdminAnnualBaseId,
    googleAdminAnnualTierPrefix,
    googleAdFreeId,
    hasGooglePubKey: Boolean(googlePubKeyB64),
    googlePubKeyPreview: googlePubKeyB64 ? `${googlePubKeyB64.slice(0, 18)}…${googlePubKeyB64.slice(-10)}` : '',
    hasGoogleServiceAccount: Boolean(googleSaEnc),
    googleServiceAccountEmail: googleSaEmail,
    googleWebhookSecret,
    appleBundleId,
    appleAdminBaseId,
    appleAdminTierPrefix,
    appleAdminAnnualBaseId,
    appleAdminAnnualTierPrefix,
    appleAdFreeId,
    appleIssuerId,
    appleKeyId,
    hasApplePrivateKey: Boolean(appleP8Enc),
    hasAppleRootPem: Boolean(appleRootPem),
    appleWebhookSecret
  };

  if (includeSecrets) {
    out.googlePubKeyB64 = googlePubKeyB64;
    out.googleServiceAccountJson = googleSaJson;
    out.applePrivateKey = applePrivateKey;
    out.appleRootPem = appleRootPem;
  }
  return out;
}

export function getPublicStoreBillingCatalog(db, user = null) {
  const cfg = getStoreBillingConfig(db);
  const qCfg = getQuotaConfig(db);
  const laCfg = getLegalAndAdsConfig(db);
  const priceLabel = getSetting(db, 'price_label', '12 € / месяц');
  const monthlyPriceLabel = getSetting(db, 'monthly_price_label', '15 € / месяц');
  const baseCents = parseFlexiblePriceCents(priceLabel);
  const monthlyBaseCents = parseFlexiblePriceCents(monthlyPriceLabel) || baseCents;
  const stepCents = qCfg.extraSlotCents;

  const adminRec = user && user.base_role === 'coach' ? getAdminQuotaRecord(db, user.id) : null;
  const currentStoreTier = Math.max(0, Math.trunc(Number(adminRec?.storeTier || 0)));

  const tiers = [];
  for (let t = 0; t <= 10; t++) {
    const addedSlots = t * QUOTA_EXPANSION_STEP;
    const totalAnnualMonthlyCents = baseCents > 0 ? baseCents + (t * stepCents) : 0;
    const totalFlexMonthlyCents = monthlyBaseCents > 0 ? monthlyBaseCents + (t * stepCents) : 0;
    tiers.push({
      tier: t,
      extraPackages: t,
      addedSlots,
      maxGroups: qCfg.baseMaxGroups + addedSlots,
      maxCoaches: qCfg.baseMaxCoaches + addedSlots,
      googleProductId: t === 0 ? cfg.googleAdminBaseId : `${cfg.googleAdminTierPrefix}${t}`,
      googleAnnualProductId: t === 0 ? cfg.googleAdminAnnualBaseId : `${cfg.googleAdminAnnualTierPrefix}${t}`,
      appleProductId: t === 0 ? cfg.appleAdminBaseId : `${cfg.appleAdminTierPrefix}${t}`,
      appleAnnualProductId: t === 0 ? cfg.appleAdminAnnualBaseId : `${cfg.appleAdminAnnualTierPrefix}${t}`,
      monthlyCents: totalAnnualMonthlyCents,
      monthlyFormatted: totalAnnualMonthlyCents > 0 ? `${formatEuroCents(totalAnnualMonthlyCents)}` : priceLabel,
      flexMonthlyCents: totalFlexMonthlyCents,
      flexMonthlyFormatted: totalFlexMonthlyCents > 0 ? `${formatEuroCents(totalFlexMonthlyCents)}` : monthlyPriceLabel
    });
  }

  return {
    enabled: cfg.enabled,
    mode: cfg.mode,
    hideDirectIbanInStores: cfg.mode === 'stores_only' || (cfg.enabled && cfg.mode === 'hybrid'),
    googleReady: cfg.googleReady,
    appleReady: cfg.appleReady,
    googlePackage: cfg.googlePackage,
    appleBundleId: cfg.appleBundleId,
    currentStoreTier,
    currentPlanCycle: String(adminRec?.planCycle || ''),
    currentStorePlatform: String(adminRec?.storePlatform || ''),
    adminBasePriceLabel: priceLabel,
    adminAnnualPriceLabel: priceLabel,
    adminMonthlyPriceLabel: monthlyPriceLabel,
    adminBaseCents: baseCents,
    adminMonthlyBaseCents: monthlyBaseCents,
    adminStepCents: stepCents,
    adminStepFormatted: formatEuroCents(stepCents),
    adminBillingPeriod: 'month',
    adFreeBillingPeriod: 'year',
    adFreeYearCents: laCfg.adFreeYearCents,
    adFreeYearFormatted: laCfg.adFreeYearFormatted,
    products: {
      google: {
        adminBase: cfg.googleAdminBaseId,
        adminTierPrefix: cfg.googleAdminTierPrefix,
        adminAnnualBase: cfg.googleAdminAnnualBaseId,
        adminAnnualTierPrefix: cfg.googleAdminAnnualTierPrefix,
        adFreeYear: cfg.googleAdFreeId
      },
      apple: {
        adminBase: cfg.appleAdminBaseId,
        adminTierPrefix: cfg.appleAdminTierPrefix,
        adminAnnualBase: cfg.appleAdminAnnualBaseId,
        adminAnnualTierPrefix: cfg.appleAdminAnnualTierPrefix,
        adFreeYear: cfg.appleAdFreeId
      }
    },
    tiers
  };
}

export function saveStoreBillingConfig(db, b, { encryptFn }) {
  if (!b || typeof b !== 'object') return;
  if (b.storeBillingEnabled !== undefined) {
    const en = b.storeBillingEnabled === true || b.storeBillingEnabled === '1' || b.storeBillingEnabled === 1;
    setSetting(db, 'store_billing_enabled', en ? '1' : '0');
  }
  if (b.storeBillingMode !== undefined) {
    setSetting(db, 'store_billing_mode', normalizeStoreBillingMode(b.storeBillingMode));
  }
  const strClean = (v, max = 140) => String(v ?? '').trim().replace(/[\x00-\x1f\x7f]/g, '').slice(0, max);

  if (b.googlePackage !== undefined) {
    let pkg = strClean(b.googlePackage, 140) || 'com.steptogether.app';
    if (pkg === 'app.nashascena.demo') pkg = 'com.steptogether.app';
    setSetting(db, 'iap_google_package', pkg);
  }
  if (b.googleAdminBaseId !== undefined) {
    setSetting(db, 'iap_google_admin_base_id', strClean(b.googleAdminBaseId, 140) || 'steptogether_admin_monthly');
  }
  if (b.googleAdminTierPrefix !== undefined) {
    setSetting(db, 'iap_google_admin_tier_prefix', strClean(b.googleAdminTierPrefix, 120) || 'steptogether_admin_tier_');
  }
  if (b.googleAdminAnnualBaseId !== undefined) {
    setSetting(db, 'iap_google_admin_annual_base_id', strClean(b.googleAdminAnnualBaseId, 140) || 'steptogether_admin_annual');
  }
  if (b.googleAdminAnnualTierPrefix !== undefined) {
    setSetting(db, 'iap_google_admin_annual_tier_prefix', strClean(b.googleAdminAnnualTierPrefix, 120) || 'steptogether_admin_annual_tier_');
  }
  if (b.googleAdFreeId !== undefined) {
    setSetting(db, 'iap_google_adfree_id', strClean(b.googleAdFreeId, 140) || 'steptogether_adfree_yearly');
  }
  if (b.clearGoogleCredentials === true) {
    setSetting(db, 'iap_google_pubkey_b64', '');
    setSetting(db, 'iap_google_sa_enc', '');
  } else {
    if (typeof b.googlePubKeyB64 === 'string' && b.googlePubKeyB64.trim()) {
      const cleanedKey = b.googlePubKeyB64.trim().slice(0, 4096);
      parseGoogleRsaPublicKey(cleanedKey); // validates RSA format immediately
      setSetting(db, 'iap_google_pubkey_b64', cleanedKey);
    }
    if (typeof b.googleServiceAccountJson === 'string' && b.googleServiceAccountJson.trim()) {
      let parsedSa = null;
      try {
        parsedSa = JSON.parse(b.googleServiceAccountJson.trim());
      } catch {
        failBilling(400, 'invalid_google_service_account_json');
      }
      if (!parsedSa?.client_email || !parsedSa?.private_key) {
        failBilling(400, 'invalid_google_service_account_json');
      }
      setSetting(db, 'iap_google_sa_enc', encryptFn(db, JSON.stringify(parsedSa)));
    }
  }

  if (b.appleBundleId !== undefined) {
    setSetting(db, 'iap_apple_bundle_id', strClean(b.appleBundleId, 140) || 'com.steptogether.app');
  }
  if (b.appleAdminBaseId !== undefined) {
    setSetting(db, 'iap_apple_admin_base_id', strClean(b.appleAdminBaseId, 140) || 'com.steptogether.admin.tier0');
  }
  if (b.appleAdminTierPrefix !== undefined) {
    setSetting(db, 'iap_apple_admin_tier_prefix', strClean(b.appleAdminTierPrefix, 120) || 'com.steptogether.admin.tier');
  }
  if (b.appleAdminAnnualBaseId !== undefined) {
    setSetting(db, 'iap_apple_admin_annual_base_id', strClean(b.appleAdminAnnualBaseId, 140) || 'com.steptogether.admin.annual.tier0');
  }
  if (b.appleAdminAnnualTierPrefix !== undefined) {
    setSetting(db, 'iap_apple_admin_annual_tier_prefix', strClean(b.appleAdminAnnualTierPrefix, 120) || 'com.steptogether.admin.annual.tier');
  }
  if (b.appleAdFreeId !== undefined) {
    setSetting(db, 'iap_apple_adfree_id', strClean(b.appleAdFreeId, 140) || 'com.steptogether.adfree.yearly');
  }
  if (b.appleIssuerId !== undefined) {
    setSetting(db, 'iap_apple_issuer_id', strClean(b.appleIssuerId, 100));
  }
  if (b.appleKeyId !== undefined) {
    setSetting(db, 'iap_apple_key_id', strClean(b.appleKeyId, 40));
  }
  if (b.clearAppleCredentials === true) {
    setSetting(db, 'iap_apple_p8_enc', '');
    setSetting(db, 'iap_apple_root_pem', '');
  } else {
    if (typeof b.applePrivateKey === 'string' && b.applePrivateKey.trim()) {
      const p8 = b.applePrivateKey.trim().slice(0, 8192);
      try {
        createPrivateKey(p8);
      } catch {
        failBilling(400, 'invalid_apple_p8_key');
      }
      setSetting(db, 'iap_apple_p8_enc', encryptFn(db, p8));
    }
    if (typeof b.appleRootPem === 'string') {
      const pem = b.appleRootPem.trim().slice(0, 8192);
      if (pem) {
        try {
          if (pem.includes('BEGIN CERTIFICATE')) new X509Certificate(pem);
          else createPublicKey(pem);
        } catch {
          failBilling(400, 'invalid_apple_root_pem');
        }
        setSetting(db, 'iap_apple_root_pem', pem);
      }
    }
  }

  if (b.rotateStoreWebhookSecrets === true) {
    setSetting(db, 'iap_google_webhook_secret', randomBytes(20).toString('base64url'));
    setSetting(db, 'iap_apple_webhook_secret', randomBytes(20).toString('base64url'));
  }
}

export function resolveStoreProduct(cfg, platform, productId, basePlanOrTierHint = '') {
  const pid = String(productId || '').trim();
  if (!pid) failBilling(400, 'missing_product_id');
  const isApple = platform === 'apple';
  const adFreeId = isApple ? cfg.appleAdFreeId : cfg.googleAdFreeId;
  const adminBaseId = isApple ? cfg.appleAdminBaseId : cfg.googleAdminBaseId;
  const tierPrefix = isApple ? cfg.appleAdminTierPrefix : cfg.googleAdminTierPrefix;
  const adminAnnualBaseId = isApple ? cfg.appleAdminAnnualBaseId : cfg.googleAdminAnnualBaseId;
  const annualTierPrefix = isApple ? cfg.appleAdminAnnualTierPrefix : cfg.googleAdminAnnualTierPrefix;
  const hintStr = String(basePlanOrTierHint || '').trim();
  const isAnnualHint = /(?:annual|yearly|year|12m|installment)/i.test(hintStr);

  if (pid === adFreeId) {
    return {
      kind: 'adfree',
      platform,
      productId: pid,
      period: 'year',
      planCycle: 'year',
      defaultDays: 365,
      tier: 0,
      extraSlots: 0
    };
  }

  if (pid === adminAnnualBaseId) {
    let tier = 0;
    const hintMatch = hintStr.match(/tier[-_]?(\d{1,2})$/i);
    if (hintMatch) tier = Math.max(0, Math.min(MAX_ADMIN_TIER, Number(hintMatch[1])));
    return {
      kind: 'admin_sub',
      platform,
      productId: pid,
      period: 'year',
      planCycle: 'year',
      defaultDays: isApple ? 365 : 31,
      tier,
      extraSlots: tier * QUOTA_EXPANSION_STEP
    };
  }

  if (annualTierPrefix && pid.startsWith(annualTierPrefix)) {
    const suffix = pid.slice(annualTierPrefix.length).replace(/^[-_]/, '');
    if (/^\d{1,2}$/.test(suffix)) {
      const tier = Math.max(0, Math.min(MAX_ADMIN_TIER, Number(suffix)));
      return {
        kind: 'admin_sub',
        platform,
        productId: pid,
        period: 'year',
        planCycle: 'year',
        defaultDays: isApple ? 365 : 31,
        tier,
        extraSlots: tier * QUOTA_EXPANSION_STEP
      };
    }
  }

  if (pid === adminBaseId) {
    let tier = 0;
    const hintMatch = hintStr.match(/tier[-_]?(\d{1,2})$/i);
    if (hintMatch) {
      tier = Math.max(0, Math.min(MAX_ADMIN_TIER, Number(hintMatch[1])));
    }
    return {
      kind: 'admin_sub',
      platform,
      productId: pid,
      period: isAnnualHint ? 'year' : 'month',
      planCycle: isAnnualHint ? 'year' : 'month',
      defaultDays: isAnnualHint && isApple ? 365 : 31,
      tier,
      extraSlots: tier * QUOTA_EXPANSION_STEP
    };
  }

  if (tierPrefix && pid.startsWith(tierPrefix)) {
    const suffix = pid.slice(tierPrefix.length).replace(/^[-_]/, '');
    if (/^\d{1,2}$/.test(suffix)) {
      const tier = Math.max(0, Math.min(MAX_ADMIN_TIER, Number(suffix)));
      return {
        kind: 'admin_sub',
        platform,
        productId: pid,
        period: isAnnualHint ? 'year' : 'month',
        planCycle: isAnnualHint ? 'year' : 'month',
        defaultDays: isAnnualHint && isApple ? 365 : 31,
        tier,
        extraSlots: tier * QUOTA_EXPANSION_STEP
      };
    }
  }

  failBilling(400, 'unknown_product_id', { productId: pid });
}

function parseGoogleRsaPublicKey(rawKey) {
  const clean = String(rawKey || '').trim();
  if (!clean) failBilling(400, 'invalid_google_public_key');
  try {
    if (clean.includes('-----BEGIN')) {
      return createPublicKey(clean);
    }
    const der = Buffer.from(clean.replace(/\s+/g, ''), 'base64');
    return createPublicKey({ key: der, format: 'der', type: 'spki' });
  } catch {
    failBilling(400, 'invalid_google_public_key');
  }
}

async function fetchGoogleAccessToken(serviceAccountJson) {
  const sa = typeof serviceAccountJson === 'string' ? JSON.parse(serviceAccountJson) : serviceAccountJson;
  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64UrlEncode(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64UrlEncode(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/androidpublisher',
    aud: sa.token_uri || 'https://oauth2.googleapis.com/token',
    iat: nowSec - 10,
    exp: nowSec + 3300
  }));
  const signingInput = `${header}.${claim}`;
  const privKey = createPrivateKey(sa.private_key);
  const sig = cryptoSign('RSA-SHA256', Buffer.from(signingInput, 'utf8'), privKey);
  const assertion = `${signingInput}.${b64UrlEncode(sig)}`;

  const res = await fetch(sa.token_uri || 'https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion
    }).toString()
  });
  if (!res.ok) failBilling(502, 'google_oauth_failed');
  const data = await res.json();
  if (!data?.access_token) failBilling(502, 'google_oauth_failed');
  return String(data.access_token);
}

async function queryGoogleSubscriptionApi(cfg, purchaseToken, productIdHint = '') {
  const accessToken = await fetchGoogleAccessToken(cfg.googleServiceAccountJson);
  const pkg = encodeURIComponent(cfg.googlePackage);
  const tok = encodeURIComponent(purchaseToken);
  const url = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${pkg}/purchases/subscriptionsv2/tokens/${tok}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` }
  });
  if (!res.ok) failBilling(401, 'google_token_verification_failed', { upstreamStatus: res.status });
  const sub = await res.json();
  const state = String(sub?.subscriptionState || '');
  const line = Array.isArray(sub?.lineItems) && sub.lineItems[0] ? sub.lineItems[0] : {};
  const productId = String(line.productId || productIdHint || '').trim();
  const basePlanId = String(line?.offerDetails?.basePlanId || '').trim();
  const startMs = sub?.startTime ? Date.parse(sub.startTime) : 0;
  const expiryMs = line.expiryTime ? Date.parse(line.expiryTime) : 0;
  const isActive =
    state === 'SUBSCRIPTION_STATE_ACTIVE' ||
    state === 'SUBSCRIPTION_STATE_IN_GRACE_PERIOD' ||
    (expiryMs > Date.now() && state !== 'SUBSCRIPTION_STATE_REVOKED');

  if (!isActive) {
    failBilling(402, 'subscription_not_active', { subscriptionState: state, expiryMs });
  }

  // Acknowledge automatically if still pending so Google Play never auto-refunds after 3 days
  if (sub?.acknowledgementState === 'ACKNOWLEDGEMENT_STATE_PENDING' && productId) {
    const ackUrl = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${pkg}/purchases/subscriptions/${encodeURIComponent(productId)}/tokens/${tok}:acknowledge`;
    await fetch(ackUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({})
    }).catch(() => {});
  }

  return {
    platform: 'google',
    productId,
    basePlanId,
    purchaseToken,
    transactionId: String(sub?.latestOrderId || purchaseToken.slice(0, 48)),
    startedAtMs: Number.isFinite(startMs) && startMs > 0 ? startMs : 0,
    expiresAtMs: Number.isFinite(expiryMs) && expiryMs > 0 ? expiryMs : 0,
    autoRenewing: line?.autoRenewingPlan ? line.autoRenewingPlan.autoRenewEnabled !== false : true
  };
}

export async function verifyGooglePlayPurchase(db, payload, { decryptFn }) {
  const cfg = getStoreBillingConfig(db, { decryptFn, includeSecrets: true });
  if (!cfg.googlePubKeyB64 && !cfg.googleServiceAccountJson) {
    failBilling(503, 'store_verification_not_configured');
  }

  const rawOriginalJson = typeof payload?.purchaseData === 'string'
    ? payload.purchaseData
    : (typeof payload?.originalJson === 'string' ? payload.originalJson : '');
  const signatureB64 = typeof payload?.signature === 'string' ? payload.signature.trim() : '';
  let parsedData = null;

  if (rawOriginalJson && cfg.googlePubKeyB64) {
    if (!signatureB64) failBilling(401, 'missing_store_signature');
    const pubKey = parseGoogleRsaPublicKey(cfg.googlePubKeyB64);
    const dataBuf = Buffer.from(rawOriginalJson, 'utf8');
    const sigBuf = Buffer.from(signatureB64, 'base64');
    const okSha1 = cryptoVerify('RSA-SHA1', dataBuf, pubKey, sigBuf);
    const okSha256 = okSha1 ? true : cryptoVerify('RSA-SHA256', dataBuf, pubKey, sigBuf);
    if (!okSha1 && !okSha256) {
      failBilling(401, 'invalid_store_signature');
    }
    try {
      parsedData = JSON.parse(rawOriginalJson);
    } catch {
      failBilling(400, 'invalid_purchase_payload');
    }
    if (parsedData.packageName && parsedData.packageName !== cfg.googlePackage) {
      failBilling(401, 'wrong_package_name');
    }
    // Google Play purchaseState: 0 = PURCHASED, 1 = CANCELED, 2 = PENDING (in JSON INAPP_PURCHASE_DATA)
    if (parsedData.purchaseState !== undefined && Number(parsedData.purchaseState) !== 0) {
      failBilling(402, 'purchase_not_completed');
    }
  }

  const purchaseToken = String(
    parsedData?.purchaseToken ||
    parsedData?.token ||
    payload?.purchaseToken ||
    ''
  ).trim();
  if (!purchaseToken || purchaseToken.length < 8) {
    failBilling(400, 'missing_purchase_token');
  }

  const productList = Array.isArray(parsedData?.products) ? parsedData.products : (Array.isArray(parsedData?.productIds) ? parsedData.productIds : []);
  const productIdHint = String(
    parsedData?.productId ||
    productList[0] ||
    payload?.productId ||
    ''
  ).trim();
  const basePlanIdHint = String(parsedData?.basePlanId || payload?.basePlanId || '').trim();

  // If Google Service Account API is configured, query real-time subscription expiry & auto-acknowledge
  if (cfg.googleServiceAccountJson) {
    const apiRes = await queryGoogleSubscriptionApi(cfg, purchaseToken, productIdHint);
    const resolved = resolveStoreProduct(cfg, 'google', apiRes.productId || productIdHint, apiRes.basePlanId || basePlanIdHint);
    return {
      ...apiRes,
      resolved
    };
  }

  // Otherwise rely on verified RSA-signed Play Billing JSON receipt
  if (!parsedData) {
    failBilling(401, 'missing_signed_purchase_data');
  }
  const resolved = resolveStoreProduct(cfg, 'google', productIdHint, basePlanIdHint);
  const purchaseTimeMs = Number(parsedData.purchaseTime || Date.now());
  const explicitExpiryMs = Number(parsedData.expiryTimeMillis || 0);
  const computedExpiryMs = explicitExpiryMs > 0
    ? explicitExpiryMs
    : Math.max(Date.now(), purchaseTimeMs) + resolved.defaultDays * 86400000;

  if (computedExpiryMs <= Date.now()) {
    failBilling(402, 'subscription_expired_in_receipt');
  }

  return {
    platform: 'google',
    productId: resolved.productId,
    basePlanId: basePlanIdHint,
    purchaseToken,
    transactionId: String(parsedData.orderId || createHash('sha256').update(purchaseToken).digest('hex').slice(0, 24)),
    startedAtMs: Number.isFinite(purchaseTimeMs) && purchaseTimeMs > 0 ? purchaseTimeMs : Date.now(),
    lastPaidAtMs: Number.isFinite(purchaseTimeMs) && purchaseTimeMs > 0 ? purchaseTimeMs : Date.now(),
    expiresAtMs: computedExpiryMs,
    autoRenewing: parsedData.autoRenewing !== false,
    resolved
  };
}

export function verifyAppleJwsSignature(jwsToken, { trustedRootPem = '' } = {}) {
  const parts = String(jwsToken || '').trim().split('.');
  if (parts.length !== 3) failBilling(400, 'invalid_jws_format');
  let header = null;
  let payload = null;
  try {
    header = JSON.parse(b64UrlDecode(parts[0]).toString('utf8'));
    payload = JSON.parse(b64UrlDecode(parts[1]).toString('utf8'));
  } catch {
    failBilling(400, 'invalid_jws_json');
  }
  if (header?.alg !== 'ES256') {
    failBilling(401, 'unsupported_jws_alg');
  }
  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'utf8');
  const sigBuf = b64UrlDecode(parts[2]);

  if (Array.isArray(header.x5c) && header.x5c.length >= 2) {
    let certs = [];
    try {
      certs = header.x5c.map((b64) => new X509Certificate(Buffer.from(String(b64), 'base64')));
    } catch {
      failBilling(401, 'invalid_x5c_certificate');
    }
    const now = Date.now();
    for (let i = 0; i < certs.length; i++) {
      const vf = Date.parse(certs[i].validFrom);
      const vt = Date.parse(certs[i].validTo);
      if ((Number.isFinite(vf) && now + 300000 < vf) || (Number.isFinite(vt) && now - 300000 > vt)) {
        failBilling(401, 'x5c_certificate_expired');
      }
      if (i < certs.length - 1) {
        if (!certs[i].verify(certs[i + 1].publicKey)) {
          failBilling(401, 'invalid_x5c_chain');
        }
      }
    }
    const rootCert = certs[certs.length - 1];
    if (!rootCert.verify(rootCert.publicKey)) {
      failBilling(401, 'root_cert_not_self_signed');
    }
    let rootTrusted = APPLE_TRUSTED_ROOT_FINGERPRINTS.has(String(rootCert.fingerprint256 || '').toUpperCase());
    if (!rootTrusted && trustedRootPem) {
      if (trustedRootPem.includes('BEGIN CERTIFICATE')) {
        const customRoot = new X509Certificate(trustedRootPem);
        rootTrusted = customRoot.fingerprint256 === rootCert.fingerprint256;
      } else {
        const customPubDer = createPublicKey(trustedRootPem).export({ type: 'spki', format: 'der' });
        const rootPubDer = rootCert.publicKey.export({ type: 'spki', format: 'der' });
        rootTrusted = customPubDer.length === rootPubDer.length && timingSafeEqual(customPubDer, rootPubDer);
      }
    }
    if (!rootTrusted) {
      failBilling(401, 'untrusted_apple_root_ca');
    }
    const sigOk = cryptoVerify('sha256', signingInput, { key: certs[0].publicKey, dsaEncoding: 'ieee-p1363' }, sigBuf);
    if (!sigOk) failBilling(401, 'invalid_jws_signature');
    return { header, payload };
  }

  // Fallback for direct public key PEM verification (when custom root/signing public key PEM is configured in Owner Panel)
  if (trustedRootPem) {
    const pubKey = trustedRootPem.includes('BEGIN CERTIFICATE')
      ? new X509Certificate(trustedRootPem).publicKey
      : createPublicKey(trustedRootPem);
    const sigOk = cryptoVerify('sha256', signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, sigBuf);
    if (!sigOk) failBilling(401, 'invalid_jws_signature');
    return { header, payload };
  }

  failBilling(401, 'missing_x5c_chain');
}

function buildAppleServerApiJwt(cfg) {
  if (!cfg.appleIssuerId || !cfg.appleKeyId || !cfg.applePrivateKey) {
    failBilling(503, 'apple_server_api_not_configured');
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64UrlEncode(JSON.stringify({ alg: 'ES256', kid: cfg.appleKeyId, typ: 'JWT' }));
  const payload = b64UrlEncode(JSON.stringify({
    iss: cfg.appleIssuerId,
    iat: nowSec - 10,
    exp: nowSec + 1200,
    aud: 'appstoreconnect-v1',
    bid: cfg.appleBundleId
  }));
  const signingInput = `${header}.${payload}`;
  const privKey = createPrivateKey(cfg.applePrivateKey);
  const sig = cryptoSign('sha256', Buffer.from(signingInput, 'utf8'), { key: privKey, dsaEncoding: 'ieee-p1363' });
  return `${signingInput}.${b64UrlEncode(sig)}`;
}

async function fetchAppleTransactionJwsFromApi(cfg, transactionId) {
  const jwt = buildAppleServerApiJwt(cfg);
  const cleanTx = encodeURIComponent(String(transactionId).trim());
  const bases = [
    'https://api.storekit.itunes.apple.com',
    'https://api.storekit-sandbox.itunes.apple.com'
  ];
  for (const base of bases) {
    const res = await fetch(`${base}/inApps/v1/transactions/${cleanTx}`, {
      headers: { Authorization: `Bearer ${jwt}` }
    });
    if (res.ok) {
      const data = await res.json();
      if (data?.signedTransactionInfo) return String(data.signedTransactionInfo);
    }
  }
  failBilling(401, 'apple_transaction_lookup_failed');
}

export async function verifyAppleStoreKitTransaction(db, body, { decryptFn }) {
  const cfg = getStoreBillingConfig(db, { decryptFn, includeSecrets: true });
  let jws = typeof body?.signedTransactionInfo === 'string' ? body.signedTransactionInfo.trim() : '';
  const txIdInput = typeof body?.transactionId === 'string' ? body.transactionId.trim() : '';

  if (!jws && txIdInput) {
    jws = await fetchAppleTransactionJwsFromApi(cfg, txIdInput);
  }
  if (!jws) {
    failBilling(400, 'missing_signed_transaction');
  }

  const { payload } = verifyAppleJwsSignature(jws, { trustedRootPem: cfg.appleRootPem });
  if (payload.bundleId && cfg.appleBundleId && payload.bundleId !== cfg.appleBundleId) {
    failBilling(401, 'wrong_apple_bundle_id');
  }
  if (payload.revocationDate) {
    failBilling(402, 'apple_transaction_revoked');
  }

  const productId = String(payload.productId || '').trim();
  const resolved = resolveStoreProduct(cfg, 'apple', productId);
  const originalTransactionId = String(payload.originalTransactionId || payload.transactionId || '').trim();
  const transactionId = String(payload.transactionId || originalTransactionId).trim();
  if (!originalTransactionId) {
    failBilling(400, 'missing_original_transaction_id');
  }

  const purchaseDateMs = Number(payload.purchaseDate || Date.now());
  const originalPurchaseDateMs = Number(payload.originalPurchaseDate || purchaseDateMs || Date.now());
  const expiresDateMs = Number(payload.expiresDate || 0);
  const computedExpiryMs = expiresDateMs > 0
    ? expiresDateMs
    : Math.max(Date.now(), purchaseDateMs) + resolved.defaultDays * 86400000;

  if (computedExpiryMs <= Date.now()) {
    failBilling(402, 'subscription_expired_in_receipt');
  }

  return {
    platform: 'apple',
    productId: resolved.productId,
    originalTransactionId,
    transactionId,
    startedAtMs: Number.isFinite(originalPurchaseDateMs) && originalPurchaseDateMs > 0 ? originalPurchaseDateMs : Date.now(),
    lastPaidAtMs: Number.isFinite(purchaseDateMs) && purchaseDateMs > 0 ? purchaseDateMs : Date.now(),
    expiresAtMs: computedExpiryMs,
    autoRenewing: payload.autoRenewStatus !== undefined ? Boolean(payload.autoRenewStatus) : true,
    environment: String(payload.environment || 'Production'),
    resolved
  };
}

function bindingKeyFor(verified) {
  if (verified.platform === 'apple') {
    return `iap_bind:apple:${verified.originalTransactionId}`;
  }
  const tokHash = createHash('sha256').update(String(verified.purchaseToken)).digest('hex').slice(0, 40);
  return `iap_bind:google:${tokHash}`;
}

export function getStoreBindingRecord(db, bindKey) {
  const raw = getSetting(db, bindKey, '');
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function applyVerifiedStoreEntitlement(db, user, verified, { allowRebindSameUser = true } = {}) {
  if (!user?.id) failBilling(401, 'sign_in');
  const { resolved } = verified;
  const bindKey = bindingKeyFor(verified);
  const existingBind = getStoreBindingRecord(db, bindKey);

  if (existingBind && existingBind.userId && existingBind.userId !== user.id) {
    failBilling(409, 'receipt_already_bound');
  }
  if (existingBind && !allowRebindSameUser && existingBind.userId === user.id) {
    failBilling(409, 'receipt_already_used');
  }

  const now = Date.now();
  const expiresAtMs = Math.max(now + 60000, Number(verified.expiresAtMs || (now + resolved.defaultDays * 86400000)));
  const verifiedStartedAt = Number(verified.startedAtMs || 0);
  const existingStartedAt = Number(existingBind?.startedAtMs || 0);
  const startedAtMs = verifiedStartedAt > 0 ? verifiedStartedAt : (existingStartedAt > 0 ? existingStartedAt : now);
  const lastPaidAtMs = Number(verified.lastPaidAtMs || 0) > 0 ? Number(verified.lastPaidAtMs) : now;
  const autoRenewing = verified.autoRenewing !== undefined
    ? Boolean(verified.autoRenewing)
    : (existingBind?.autoRenewing !== undefined ? Boolean(existingBind.autoRenewing) : true);

  if (resolved.kind === 'admin_sub') {
    if (user.base_role !== 'coach') {
      failBilling(403, 'admin_account_required');
    }
    const curSub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(user.id);
    const nextStatus = curSub?.status === 'lifetime' ? 'lifetime' : 'active';
    const nextExpires = nextStatus === 'lifetime' ? null : expiresAtMs;
    const storeLabel = verified.platform === 'apple' ? 'Apple App Store' : 'Google Play';
    const cycleWord = resolved.planCycle === 'year' ? 'Годовой тариф' : 'Тариф на 1 месяц';
    const tierNote = resolved.tier > 0
      ? `${storeLabel} · ${cycleWord} + ${resolved.tier} пак. (+${resolved.extraSlots}/+${resolved.extraSlots})`
      : `${storeLabel} · ${cycleWord}`;

    db.prepare(`
      INSERT INTO coach_subscriptions(user_id, status, expires_at, note, updated_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET
        status = excluded.status,
        expires_at = excluded.expires_at,
        note = excluded.note,
        updated_at = excluded.updated_at
    `).run(user.id, nextStatus, nextExpires, tierNote.slice(0, 220), now);

    // Update tiered extra packages (+2 groups / +2 Coach per tier) while preserving any manual/IBAN bonus slots
    const rec = getAdminQuotaRecord(db, user.id);
    const prevStoreSlots = Math.max(0, Math.trunc(Number(rec.storeTier || 0))) * QUOTA_EXPANSION_STEP;
    const curTotalExtra = Math.max(rec.extraGroups, rec.extraCoaches);
    const manualBonusSlots = Math.max(0, curTotalExtra - prevStoreSlots);
    const nextStoreSlots = resolved.tier * QUOTA_EXPANSION_STEP;
    const nextTotalExtra = manualBonusSlots + nextStoreSlots;
    const qCfg = getQuotaConfig(db);
    const effectiveStartedAt = (rec.storeStartedAt > 0 && verifiedStartedAt <= 0) ? rec.storeStartedAt : startedAtMs;

    saveAdminQuotaRecord(db, user.id, {
      ...rec,
      extraGroups: nextTotalExtra,
      extraCoaches: nextTotalExtra,
      storeTier: resolved.tier,
      storePlatform: verified.platform,
      storeProductId: resolved.productId,
      planCycle: resolved.planCycle || 'month',
      storeStartedAt: effectiveStartedAt,
      storeLastPaidAt: lastPaidAtMs,
      storeExpiresAt: expiresAtMs,
      storeAutoRenewing: autoRenewing,
      firstPaidAt: rec.firstPaidAt > 0 ? Math.min(rec.firstPaidAt, effectiveStartedAt) : effectiveStartedAt,
      lastPaidAt: lastPaidAtMs,
      paidSource: verified.platform === 'apple' ? 'apple' : 'google',
      lastUnlockedAt: resolved.tier > (rec.storeTier || 0) ? now : (rec.lastUnlockedAt || now),
      lastUnlockedKind: 'group',
      lastUnlockedMax: qCfg.baseMaxGroups + nextTotalExtra,
      lastUnlockedOrder: `${verified.platform.toUpperCase()}-${verified.transactionId}`.slice(0, 60)
    });

    setSetting(db, bindKey, JSON.stringify({
      userId: user.id,
      kind: 'admin_sub',
      platform: verified.platform,
      productId: resolved.productId,
      planCycle: resolved.planCycle || 'month',
      tier: resolved.tier,
      extraSlots: nextStoreSlots,
      startedAtMs: effectiveStartedAt,
      lastPaidAtMs,
      expiresAtMs,
      autoRenewing,
      lastTransactionId: verified.transactionId,
      purchaseToken: verified.purchaseToken || '',
      originalTransactionId: verified.originalTransactionId || '',
      updatedAt: now
    }));

    return {
      ok: true,
      kind: 'admin_sub',
      platform: verified.platform,
      productId: resolved.productId,
      planCycle: resolved.planCycle || 'month',
      tier: resolved.tier,
      addedSlots: nextStoreSlots,
      startedAtMs: effectiveStartedAt,
      expiresAtMs,
      autoRenewing,
      quota: getAdminQuotaStatus(db, user.id)
    };
  }

  // kind === 'adfree' (1-year Ad-Free subscription for Parents & Adult 18+ Members)
  const prevAdFree = getUserAdFreeRecord(db, user.id);
  const nextUntilMs = Math.max(Number(prevAdFree?.untilMs || 0) > now ? Number(prevAdFree.untilMs) : 0, expiresAtMs);
  const daysToGrant = Math.max(1, Math.ceil((nextUntilMs - now) / 86400000));
  const txOrderKey = `addon_order:ST-${createHash('sha256').update(`${verified.platform}:adfree:${verified.transactionId}`).digest('hex').slice(0, 6).toUpperCase()}`;

  setSetting(db, 'adfree:' + user.id, JSON.stringify({
    untilMs: nextUntilMs,
    updatedAt: now,
    source: verified.platform === 'apple' ? 'apple_iap' : 'google_play',
    orderCode: verified.transactionId
  }));

  // Record paid order once per unique store transactionId so Owner Dashboard revenue tracks net/gross accurately
  if (!getSetting(db, txOrderKey, '')) {
    const la = getLegalAndAdsConfig(db);
    const code = txOrderKey.slice('addon_order:'.length);
    setSetting(db, txOrderKey, JSON.stringify({
      code,
      userId: user.id,
      userName: user.name || '',
      userEmail: user.email || '',
      kind: 'adfree',
      qty: 1,
      addedSlots: 0,
      adFreeDays: daysToGrant,
      unitCents: la.adFreeYearCents,
      amountCents: la.adFreeYearCents,
      amountFormatted: la.adFreeYearFormatted,
      currency: 'EUR',
      mode: verified.platform === 'apple' ? 'apple_iap' : 'google_play',
      status: 'paid',
      claimedAt: now,
      createdAt: now,
      paidAt: now,
      paidSource: verified.platform === 'apple' ? 'apple_iap' : 'google_play',
      storeTransactionId: verified.transactionId
    }));
  }

  setSetting(db, bindKey, JSON.stringify({
    userId: user.id,
    kind: 'adfree',
    platform: verified.platform,
    productId: resolved.productId,
    tier: 0,
    extraSlots: 0,
    expiresAtMs: nextUntilMs,
    lastTransactionId: verified.transactionId,
    purchaseToken: verified.purchaseToken || '',
    originalTransactionId: verified.originalTransactionId || '',
    updatedAt: now
  }));

  return {
    ok: true,
    kind: 'adfree',
    platform: verified.platform,
    productId: resolved.productId,
    untilMs: nextUntilMs,
    adFree: getUserAdFreeRecord(db, user.id)
  };
}

export async function restoreStorePurchasesForUser(db, user, body, { decryptFn }) {
  if (!user?.id) failBilling(401, 'sign_in');
  const restored = [];
  const receipts = Array.isArray(body?.receipts) ? body.receipts.slice(0, 25) : [];

  for (const r of receipts) {
    if (!r || typeof r !== 'object') continue;
    if (r.platform === 'google' && (r.purchaseData || r.purchaseToken)) {
      const verified = await verifyGooglePlayPurchase(db, r, { decryptFn });
      restored.push(applyVerifiedStoreEntitlement(db, user, verified));
    } else if (r.platform === 'apple' && (r.signedTransactionInfo || r.transactionId)) {
      const verified = await verifyAppleStoreKitTransaction(db, r, { decryptFn });
      restored.push(applyVerifiedStoreEntitlement(db, user, verified));
    }
  }

  // Also check cloud-bound active store entitlements already tied to this user account
  const now = Date.now();
  const rows = db.prepare("SELECT key, value FROM platform_settings WHERE key LIKE 'iap_bind:%'").all();
  for (const row of rows) {
    try {
      const bind = JSON.parse(row.value);
      if (!bind || bind.userId !== user.id) continue;
      if (Number(bind.expiresAtMs || 0) <= now) continue;
      const alreadyHandled = restored.some((x) => x.kind === bind.kind && x.platform === bind.platform);
      if (alreadyHandled) continue;
      const cfg = getStoreBillingConfig(db);
      const resolved = resolveStoreProduct(cfg, bind.platform, bind.productId);
      restored.push(applyVerifiedStoreEntitlement(db, user, {
        platform: bind.platform,
        productId: bind.productId,
        purchaseToken: bind.purchaseToken || 'bound',
        originalTransactionId: bind.originalTransactionId || row.key.split(':').pop(),
        transactionId: bind.lastTransactionId || 'restore',
        expiresAtMs: Number(bind.expiresAtMs),
        resolved
      }));
    } catch {}
  }

  return {
    ok: true,
    restoredCount: restored.length,
    restored
  };
}

export function revokeOrDowngradeExpiredStoreEntitlement(db, bindKey, bind) {
  if (!bind?.userId) return null;
  const now = Date.now();
  if (bind.kind === 'admin_sub') {
    const curSub = db.prepare('SELECT * FROM coach_subscriptions WHERE user_id = ?').get(bind.userId);
    if (curSub && curSub.status !== 'lifetime') {
      db.prepare('UPDATE coach_subscriptions SET status = ?, expires_at = ?, updated_at = ? WHERE user_id = ?')
        .run('expired', Math.min(now, Number(curSub.expires_at || now)), now, bind.userId);
    }
    const rec = getAdminQuotaRecord(db, bind.userId);
    const prevStoreSlots = Math.max(0, Math.trunc(Number(rec.storeTier || 0))) * QUOTA_EXPANSION_STEP;
    const manualBonus = Math.max(0, Math.max(rec.extraGroups, rec.extraCoaches) - prevStoreSlots);
    saveAdminQuotaRecord(db, bind.userId, {
      ...rec,
      extraGroups: manualBonus,
      extraCoaches: manualBonus,
      storeTier: 0,
      storeExpiresAt: now,
      storeAutoRenewing: false
    });
  } else if (bind.kind === 'adfree') {
    const curAd = getUserAdFreeRecord(db, bind.userId);
    if (curAd && curAd.untilMs > now) {
      setSetting(db, 'adfree:' + bind.userId, JSON.stringify({
        ...curAd,
        untilMs: now,
        updatedAt: now
      }));
    }
  }
  setSetting(db, bindKey, JSON.stringify({ ...bind, expiresAtMs: now, autoRenewing: false, updatedAt: now }));
  return { userId: bind.userId, kind: bind.kind, action: 'expired' };
}

export async function handleAppleServerNotificationV2(db, payload, { decryptFn }) {
  const cfg = getStoreBillingConfig(db, { decryptFn, includeSecrets: true });
  const signedPayload = typeof payload?.signedPayload === 'string' ? payload.signedPayload.trim() : '';
  if (!signedPayload) failBilling(400, 'missing_signed_payload');

  const outer = verifyAppleJwsSignature(signedPayload, { trustedRootPem: cfg.appleRootPem });
  const nType = String(outer.payload?.notificationType || '').toUpperCase();
  const subtype = String(outer.payload?.subtype || '').toUpperCase();
  const signedTx = outer.payload?.data?.signedTransactionInfo;
  if (!signedTx) return { ok: true, ignored: true, notificationType: nType };

  const txJws = verifyAppleJwsSignature(signedTx, { trustedRootPem: cfg.appleRootPem });
  const tx = txJws.payload || {};
  if (tx.bundleId && cfg.appleBundleId && tx.bundleId !== cfg.appleBundleId) {
    failBilling(401, 'wrong_apple_bundle_id');
  }
  const origId = String(tx.originalTransactionId || tx.transactionId || '').trim();
  if (!origId) return { ok: true, ignored: true };

  const bindKey = `iap_bind:apple:${origId}`;
  const bind = getStoreBindingRecord(db, bindKey);
  if (!bind?.userId) {
    return { ok: true, unbound: true, notificationType: nType };
  }
  const user = db.prepare('SELECT id, name, email, base_role FROM users WHERE id = ?').get(bind.userId);
  if (!user) return { ok: true, userDeleted: true };

  if (nType === 'EXPIRED' || nType === 'REVOKE' || nType === 'REFUND' || tx.revocationDate) {
    const rev = revokeOrDowngradeExpiredStoreEntitlement(db, bindKey, bind);
    return { ok: true, notificationType: nType, subtype, ...rev };
  }

  // DID_RENEW, SUBSCRIBED, DID_CHANGE_RENEWAL_PREF, DID_CHANGE_RENEWAL_STATUS, OFFER_REDEEMED
  const resolved = resolveStoreProduct(cfg, 'apple', String(tx.productId || bind.productId));
  const expiresAtMs = Number(tx.expiresDate || 0) || Number(bind.expiresAtMs || 0) || (Date.now() + resolved.defaultDays * 86400000);
  if (expiresAtMs <= Date.now()) {
    const rev = revokeOrDowngradeExpiredStoreEntitlement(db, bindKey, bind);
    return { ok: true, notificationType: nType, subtype, ...rev };
  }

  const nextAutoRenew = subtype === 'AUTO_RENEW_DISABLED'
    ? false
    : (subtype === 'AUTO_RENEW_ENABLED' ? true : (bind.autoRenewing !== undefined ? Boolean(bind.autoRenewing) : true));
  const startedAtMs = Number(tx.originalPurchaseDate || bind.startedAtMs || tx.purchaseDate || Date.now());
  const lastPaidAtMs = Number(tx.purchaseDate || bind.lastPaidAtMs || Date.now());

  const applied = applyVerifiedStoreEntitlement(db, user, {
    platform: 'apple',
    productId: resolved.productId,
    originalTransactionId: origId,
    transactionId: String(tx.transactionId || origId),
    startedAtMs,
    lastPaidAtMs,
    expiresAtMs,
    autoRenewing: nextAutoRenew,
    resolved
  });
  return { ok: true, notificationType: nType, subtype, userId: user.id, applied };
}

export async function handleGoogleRtdnWebhook(db, payload, { decryptFn }) {
  const cfg = getStoreBillingConfig(db, { decryptFn, includeSecrets: true });
  let notif = payload;
  if (payload?.message?.data) {
    try {
      notif = JSON.parse(Buffer.from(String(payload.message.data), 'base64').toString('utf8'));
    } catch {
      failBilling(400, 'invalid_pubsub_base64');
    }
  }
  if (notif?.packageName && notif.packageName !== cfg.googlePackage) {
    failBilling(401, 'wrong_package_name');
  }
  const subNotif = notif?.subscriptionNotification;
  if (!subNotif?.purchaseToken) {
    return { ok: true, ignored: true };
  }
  const purchaseToken = String(subNotif.purchaseToken).trim();
  const tokHash = createHash('sha256').update(purchaseToken).digest('hex').slice(0, 40);
  const bindKey = `iap_bind:google:${tokHash}`;
  const bind = getStoreBindingRecord(db, bindKey);
  if (!bind?.userId) {
    return { ok: true, unbound: true };
  }
  const user = db.prepare('SELECT id, name, email, base_role FROM users WHERE id = ?').get(bind.userId);
  if (!user) return { ok: true, userDeleted: true };

  // Google RTDN notificationType: 1=RECOVERED, 2=RENEWED, 3=CANCELED (auto-renew off), 4=PURCHASED, 7=RESTARTED, 12=REVOKED, 13=EXPIRED
  const nCode = Number(subNotif.notificationType || 0);
  if (nCode === 12 || nCode === 13) {
    const rev = revokeOrDowngradeExpiredStoreEntitlement(db, bindKey, bind);
    return { ok: true, notificationType: nCode, ...rev };
  }

  if (cfg.googleServiceAccountJson) {
    const apiRes = await queryGoogleSubscriptionApi(cfg, purchaseToken, subNotif.subscriptionId || bind.productId);
    const resolved = resolveStoreProduct(cfg, 'google', apiRes.productId || subNotif.subscriptionId || bind.productId, apiRes.basePlanId);
    const autoRenewing = nCode === 3 ? false : Boolean(apiRes.autoRenewing);
    const applied = applyVerifiedStoreEntitlement(db, user, { ...apiRes, autoRenewing, resolved });
    return { ok: true, notificationType: nCode, userId: user.id, applied };
  }

  // When only RSA key is configured: handle auto-renew cancellation (3) or restart (7) without falsely adding +30 days
  if (nCode === 3 || (nCode === 7 && !subNotif.expiryTimeMillis && Number(bind.expiresAtMs || 0) > Date.now())) {
    const nextAutoRenew = nCode !== 3;
    const now = Date.now();
    const keepExpiryMs = Number(subNotif.expiryTimeMillis || bind.expiresAtMs || 0);
    setSetting(db, bindKey, JSON.stringify({
      ...bind,
      expiresAtMs: keepExpiryMs || bind.expiresAtMs,
      autoRenewing: nextAutoRenew,
      updatedAt: now
    }));
    if (bind.kind === 'admin_sub') {
      const rec = getAdminQuotaRecord(db, user.id);
      saveAdminQuotaRecord(db, user.id, {
        ...rec,
        storeAutoRenewing: nextAutoRenew,
        ...(keepExpiryMs > 0 ? { storeExpiresAt: keepExpiryMs } : {})
      });
    }
    return { ok: true, notificationType: nCode, userId: user.id, autoRenewing: nextAutoRenew, expiresAtMs: keepExpiryMs };
  }

  // Renewal / recovery / purchase when only RSA key is configured
  const productId = String(subNotif.subscriptionId || bind.productId || '').trim();
  const resolved = resolveStoreProduct(cfg, 'google', productId);
  const expiresAtMs = Number(subNotif.expiryTimeMillis || 0) || (Math.max(Date.now(), Number(bind.expiresAtMs || 0)) + resolved.defaultDays * 86400000);
  const applied = applyVerifiedStoreEntitlement(db, user, {
    platform: 'google',
    productId: resolved.productId,
    purchaseToken,
    transactionId: `RTDN-${Date.now()}`,
    startedAtMs: Number(bind.startedAtMs || Date.now()),
    lastPaidAtMs: Date.now(),
    expiresAtMs,
    autoRenewing: true,
    resolved
  });
  return { ok: true, notificationType: nCode, userId: user.id, applied };
}

export async function deferGooglePlaySubscriptionDays(db, {
  packageName = '',
  productId = '',
  purchaseToken = '',
  currentExpiryMs = 0,
  addDays = 30
} = {}, { decryptFn } = {}) {
  const cleanDays = Math.max(1, Math.min(365, Math.trunc(Number(addDays || 30))));
  const baseExpiryMs = Math.max(Date.now(), Number(currentExpiryMs || 0));
  const desiredExpiryMs = baseExpiryMs + cleanDays * 86400000;
  const cfg = getStoreBillingConfig(db, { decryptFn, includeSecrets: true });
  const pid = String(productId || '').trim();
  const tok = String(purchaseToken || '').trim();
  if (!cfg.googleServiceAccountJson || !pid || !tok || Number(currentExpiryMs || 0) <= 0) {
    return { ok: true, deferredInGoogle: false, newExpiryMs: desiredExpiryMs };
  }
  try {
    const accessToken = await fetchGoogleAccessToken(cfg.googleServiceAccountJson);
    const pkg = encodeURIComponent(String(packageName || cfg.googlePackage).trim());
    const url = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${pkg}/purchases/subscriptions/${encodeURIComponent(pid)}/tokens/${encodeURIComponent(tok)}:defer`;
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        deferralInfo: {
          expectedExpiryTimeMillis: String(Math.trunc(Number(currentExpiryMs))),
          desiredExpiryTimeMillis: String(Math.trunc(desiredExpiryMs))
        }
      })
    });
    if (!res.ok) {
      return { ok: true, deferredInGoogle: false, newExpiryMs: desiredExpiryMs, upstreamStatus: res.status };
    }
    const data = await res.json().catch(() => ({}));
    const newMs = Number(data?.newExpiryTimeMillis || desiredExpiryMs);
    return { ok: true, deferredInGoogle: true, newExpiryMs: Number.isFinite(newMs) && newMs > 0 ? newMs : desiredExpiryMs };
  } catch {
    return { ok: true, deferredInGoogle: false, newExpiryMs: desiredExpiryMs };
  }
}
