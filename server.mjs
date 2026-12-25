import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,randomUUID,createHash,createHmac,createPrivateKey,scrypt as derive,timingSafeEqual} from 'node:crypto';
import {promisify} from 'node:util';
import {createReadStream,existsSync,mkdirSync,readFileSync,statSync,unlinkSync,writeFileSync} from 'node:fs';
import {gzipSync,inflateRawSync} from 'node:zlib';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {initWorkspace,getWorkspaceState,saveWorkspaceState,computeAgeYears,getUserBlockedIds,isEitherUserBlocked,normalizeChatPolicy,effectiveChatCaps,sanitizePayPalUrl,sanitizeChatMemberSpecs,isUserInChatRoom,resolveChatRoomUserIds,viewerOwnChatSpecs,buildGroupChatCandidates,hydratePollObject,normalizeNoticeAudiences,resolveNoticeTargetUserIds,PREVIOUS_RELEASES_ARCHIVE,UI_LAYOUT_GROUPS,normalizeUiLayoutSlot,normalizeUiLayout,normalizeChildPermissions,getLinkedChildPermissions,encryptChildPassword,encryptStoredBlob,decryptStoredBlob,encryptStoredText,decryptStoredText} from './workspace-state.mjs';
import {initPush,createPushService,pushText} from './web-push.mjs';
import {initTranslationCache,normalizeAppLang,CHAT_TRANSLATION_ENABLED,ALLOWED_CHAT_REACTION_EMOJIS,formatClubStickerPreview,translateText,translateBatch,buildStateTranslationsMap,localizeStateDataForLang} from './translate.mjs';
import {loadIdentity} from './identity.mjs';
import {createWebAuthnService} from './webauthn.mjs';
import {BREVO_DAILY_LIMIT,RESET_COOLDOWN_MS,buildPasswordResetEmail,computeActiveQueueEta,getCloudMailConfig,isBrevoQuotaError,nextUtcMidnightMs,readMailQuotaState,sendBrevoOrConfiguredMail,sendConfiguredMail,utcDayKey,writeMailQuotaState} from './registration-mail.mjs';
import {ensureAssetsUnpacked} from './unpack-assets.mjs';
import {DEFAULT_OWNER_EMAIL,DEFAULT_OWNER_STAT_ORDER,DEFAULT_OWNER_TILE_ORDER,adjustAdminQuotaManual,cancelAddonOrder,claimAddonOrderSent,clearCancelledAddonOrders,createInitialCoachSubscription,createModerationReport,createOrReuseAddonOrder,createSupabaseSync,deleteAddonOrder,deleteOwnerAppEntry,encodeQrSvgDataUrl,evaluateCoachSubscription,fulfillAddonOrder,getAddonOrderForUser,getAdminQuotaStatus,getAppDistributionConfig,getLegalAndAdsConfig,getOwnerAdminBroadcast,getOwnerAppsRegistry,getOwnerDashboardData,getPublicSubscriptionPlan,getQuotaConfig,getUserAdFreeRecord,grantUserAdFreeDays,giftAdminFreeMonth,initCloudSchema,isAdminAdsDisabled,isExistingAssistantOfOwner,isValidIbanChecksum,normalizeExtraSlotPeriod,normalizeIban,normalizeOwnerOrder,processIncomingBankTransactions,recordAdEvent,recordDownload,recordOwnerManualSubscriptionMeta,resolveModerationReport,sanitizeStoreHttpsUrl,saveOwnerAdminBroadcast,saveOwnerAppEntry,saveOwnerAppsOrder,setAdminAdsDisabled,transferAdminOwnership} from './supabase-sync.mjs';
import {applyVerifiedStoreEntitlement,deferGooglePlaySubscriptionDays,ensureStoreBillingDefaults,getPublicStoreBillingCatalog,getStoreBillingConfig,handleAppleServerNotificationV2,handleGoogleRtdnWebhook,restoreStorePurchasesForUser,saveStoreBillingConfig,verifyAppleStoreKitTransaction,verifyGooglePlayPurchase} from './store-billing.mjs';
import {assertCleanChatText,ensureProfanityFilterDefaults,getProfanityFilterConfig,saveProfanityFilterConfig} from './profanity-filter.mjs';
const base=path.dirname(fileURLToPath(import.meta.url)),scrypt=promisify(derive);
const digest=v=>createHash('sha256').update(v).digest('hex'),id=()=>randomUUID(),token=()=>randomBytes(32).toString('base64url');
const rights=['createEvents','editOwn','editAll','inviteParents','inviteStudents','managePayments','manageAttendance','viewParentPhones','deleteGroups'];
const MAX_MEDIA_BYTES=60*1024*1024;
const MEDIA_MIME_EXT={'audio/mpeg':'.mp3','audio/mp3':'.mp3','audio/mp4':'.m4a','audio/x-m4a':'.m4a','audio/aac':'.aac','audio/ogg':'.ogg','audio/opus':'.ogg','audio/wav':'.wav','audio/x-wav':'.wav','audio/wave':'.wav','audio/webm':'.webm','audio/x-webm':'.webm','audio/flac':'.flac','audio/x-flac':'.flac','video/mp4':'.mp4','video/webm':'.webm','video/quicktime':'.mov','image/jpeg':'.jpg','image/jpg':'.jpg','image/png':'.png','image/webp':'.webp','image/gif':'.gif','application/pdf':'.pdf'};
const MEDIA_EXT_MIME={'.mp3':'audio/mpeg','.m4a':'audio/mp4','.aac':'audio/aac','.ogg':'audio/ogg','.wav':'audio/wav','.flac':'audio/flac','.mp4':'video/mp4','.mov':'video/quicktime','.webm':'video/webm','.jpg':'image/jpeg','.jpeg':'image/jpeg','.png':'image/png','.webp':'image/webp','.gif':'image/gif','.pdf':'application/pdf'};
function resolveGroupMediaType(rawMime,filename,prefKind){
 const cleanMime=String(rawMime||'').split(';')[0].trim().toLowerCase();
 const extMatch=String(filename||'').toLowerCase().match(/\.[a-z0-9]{1,8}$/);
 const rawExt=extMatch?extMatch[0]:'';
 if(prefKind==='voice'&&cleanMime==='video/webm')return{mime:'audio/webm',ext:'.webm',kind:'voice'};
 if(cleanMime&&Object.hasOwn(MEDIA_MIME_EXT,cleanMime)){
  const ext=MEDIA_MIME_EXT[cleanMime];
  const baseKind=cleanMime.startsWith('audio/')?'audio':cleanMime.startsWith('video/')?'video':'doc';
  const kind=(prefKind==='voice'&&baseKind==='audio')?'voice':baseKind;
  return{mime:cleanMime==='audio/x-webm'?'audio/webm':cleanMime,ext,kind};
 }
 if(rawExt&&Object.hasOwn(MEDIA_EXT_MIME,rawExt)){
  let mime=MEDIA_EXT_MIME[rawExt];
  if(rawExt==='.webm'&&(prefKind==='audio'||prefKind==='voice'))mime='audio/webm';
  const baseKind=mime.startsWith('audio/')?'audio':mime.startsWith('video/')?'video':'doc';
  const kind=(prefKind==='voice'&&baseKind==='audio')?'voice':baseKind;
  return{mime,ext:rawExt,kind};
 }
 return null;
}
function hasMaliciousBinarySignature(buf){
 if(!Buffer.isBuffer(buf)||!buf.length)return true;
 if(buf.length>=2&&buf[0]===0x4d&&buf[1]===0x5a)return true;
 if(buf.length>=4&&buf[0]===0x7f&&buf[1]===0x45&&buf[2]===0x4c&&buf[3]===0x46)return true;
 if(buf.length>=4){
  const m32=buf.readUInt32BE(0);
  if(m32===0xfeedface||m32===0xfeedfacf||m32===0xcefaedfe||m32===0xcffaedfe||m32===0xcafebabe)return true;
  if(m32===0x504b0304||m32===0x504b0506)return true;
 }
 if(buf.length>=2&&buf[0]===0x23&&buf[1]===0x21)return true;
 const headTxt=buf.subarray(0,Math.min(buf.length,512)).toString('utf8').replace(/^[\ufeff\s]+/,'').toLowerCase();
 if(/^(<!doctype\s+html|<html[\s>]|<script[\s>]|<svg[\s>]|<\?php|<iframe[\s>]|javascript:)/.test(headTxt))return true;
 return false;
}
export function verifyMediaMagicBytes(buf,mime){
 if(!Buffer.isBuffer(buf)||buf.length<4||hasMaliciousBinarySignature(buf))return false;
 const m=String(mime||'').toLowerCase();
 if(m==='image/jpeg'||m==='image/jpg')return buf[0]===0xff&&buf[1]===0xd8&&buf[2]===0xff;
 if(m==='image/png')return buf.length>=8&&buf[0]===0x89&&buf[1]===0x50&&buf[2]===0x4e&&buf[3]===0x47&&buf[4]===0x0d&&buf[5]===0x0a&&buf[6]===0x1a&&buf[7]===0x0a;
 if(m==='image/webp')return buf.length>=12&&buf.subarray(0,4).toString('ascii')==='RIFF'&&buf.subarray(8,12).toString('ascii')==='WEBP';
 if(m==='image/gif')return buf.length>=6&&(buf.subarray(0,6).toString('ascii')==='GIF87a'||buf.subarray(0,6).toString('ascii')==='GIF89a');
 if(m==='application/pdf')return buf.length>=5&&buf.subarray(0,5).toString('ascii')==='%PDF-';
 if(m==='audio/webm'||m==='video/webm')return buf[0]===0x1a&&buf[1]===0x45&&buf[2]===0xdf&&buf[3]===0xa3;
 if(m==='audio/ogg')return buf.subarray(0,4).toString('ascii')==='OggS';
 if(m==='audio/wav')return buf.length>=12&&buf.subarray(0,4).toString('ascii')==='RIFF'&&buf.subarray(8,12).toString('ascii')==='WAVE';
 if(m==='audio/flac')return buf.subarray(0,4).toString('ascii')==='fLaC';
 if(m==='audio/mpeg')return(buf[0]===0x49&&buf[1]===0x44&&buf[2]===0x33)||(buf[0]===0xff&&(buf[1]&0xe0)===0xe0);
 if(m==='audio/aac')return(buf[0]===0x49&&buf[1]===0x44&&buf[2]===0x33)||(buf[0]===0xff&&(buf[1]&0xf0)===0xf0)||buf.subarray(0,4).toString('ascii')==='ADIF'||(buf.length>=8&&/^(ftyp|moov|mdat|styp)$/.test(buf.subarray(4,8).toString('ascii')));
 if(m==='audio/mp4'||m==='video/mp4'||m==='video/quicktime')return buf.length>=8&&/^(ftyp|moov|mdat|wide|free|skip|pnot|styp)$/.test(buf.subarray(4,8).toString('ascii'));
 return false;
}
const themes=new Set(['classic-white','night-mode','nordic-light','aurora-glass','sage-olive','rose-ballet','soft-clay','emerald-lounge','neo-studio','stage-glow','warm-family','original','blue','peach','mint','rose','sand','lemon','sky','lilac','coral','snow']);
const assets={
 '/':'auth.html','/client.js':'client.js','/style.css':'style.css','/auth.css':'auth.css',
 '/splash.css':'splash.css','/splash.js':'splash.js',
 '/auth.js':'auth.js','/auth-locales.js':'auth-locales.js',
 '/owner':'owner.html','/owner/':'owner.html','/owner.js':'owner.js','/owner-manifest.webmanifest':'owner-manifest.webmanifest',
 '/owner-favicon.png':'owner-favicon.png','/owner-icon-192.png':'owner-icon-192.png','/owner-icon-512.png':'owner-icon-512.png',
 '/impressum':'legal.html','/impressum/':'legal.html','/privacy':'legal.html','/privacy/':'legal.html',
 '/datenschutz':'legal.html','/datenschutz/':'legal.html','/legal':'legal.html','/legal/':'legal.html',
 '/terms':'legal.html','/terms/':'legal.html','/agb':'legal.html','/agb/':'legal.html',
 '/delete-account':'legal.html','/delete-account/':'legal.html',
 '/legal.js':'legal.js','/legal.css':'legal.css',
 '/manifest.webmanifest':'manifest.webmanifest','/favicon.ico':'app/steptogether-favicon.png',
 '/app/':'app/index.html','/app/i18n.js':'app/i18n.js','/app/style.css':'app/style.css',
 '/app/app.js':'app/app.js','/app/bridge.js':'app/bridge.js','/app/boot.js':'app/boot.js',
 '/app/server.css':'app/server.css','/app/themes.css':'app/themes.css','/app/brand.css':'app/brand.css',
 '/app/theme-locales.js':'app/theme-locales.js','/app/themes.js':'app/themes.js',
 '/app/steptogether-favicon.png':'app/steptogether-favicon.png',
 '/app/steptogether-badge-96.png':'app/steptogether-badge-96.png',
 '/app/steptogether-icon-192.png':'app/steptogether-icon-192.png',
 '/app/steptogether-icon.png':'app/steptogether-icon.png',
 '/releases/manifest.json':'releases/manifest.json',
 '/releases/v42/app.js':'releases/v42/app.js','/releases/v42/bridge.js':'releases/v42/bridge.js','/releases/v42/themes.js':'releases/v42/themes.js','/releases/v42/server.css':'releases/v42/server.css','/releases/v42/i18n.js':'releases/v42/i18n.js','/releases/v42/auth-locales.js':'releases/v42/auth-locales.js',
 '/releases/v41/app.js':'releases/v41/app.js','/releases/v41/bridge.js':'releases/v41/bridge.js','/releases/v41/themes.js':'releases/v41/themes.js','/releases/v41/server.css':'releases/v41/server.css','/releases/v41/i18n.js':'releases/v41/i18n.js','/releases/v41/auth-locales.js':'releases/v41/auth-locales.js',
 '/releases/v40/app.js':'releases/v40/app.js','/releases/v40/bridge.js':'releases/v40/bridge.js','/releases/v40/themes.js':'releases/v40/themes.js','/releases/v40/server.css':'releases/v40/server.css','/releases/v40/i18n.js':'releases/v40/i18n.js','/releases/v40/auth-locales.js':'releases/v40/auth-locales.js',
 '/owner-releases/manifest.json':'owner-releases/manifest.json',
 '/owner-releases/v12/owner.js':'owner-releases/v12/owner.js',
 '/owner-releases/v11/owner.js':'owner-releases/v11/owner.js',
 '/owner-releases/v10/owner.js':'owner-releases/v10/owner.js'
};
const WEB_BUILD_VERSION='20261225a';
const OWNER_PANEL_CURRENT_RELEASE={versionCode:13,versionName:'1.3.0',date:'22.12.2026'};
const OWNER_PANEL_PREVIOUS_RELEASES=[
 {versionCode:12,versionName:'1.2.9',date:'21.12.2026',title:'Единый центр «Мои приложения»'},
 {versionCode:11,versionName:'1.2.8',date:'21.12.2026',title:'Вариант 5 Executive Pro и 5 систем'},
 {versionCode:10,versionName:'1.2.7',date:'21.12.2026',title:'Двухколоночный пульт заявок'}
];
const contentTypes={'.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.json':'application/json; charset=utf-8',
 '.html':'text/html; charset=utf-8','.png':'image/png','.webmanifest':'application/manifest+json; charset=utf-8'};
class Failure extends Error{constructor(status,code,extra=null){super(code);this.status=status;this.extra=extra}}
const fail=(status,code,extra=null)=>{throw new Failure(status,code,extra)};
const cleanCtrl=s=>s.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g,'');
const str=(v,max=200)=>typeof v==='string'?cleanCtrl(v).trim().slice(0,max):'';
const validPhone=v=>{const s=String(v||'').trim();return /^\+?[\d\s().-]{6,35}$/.test(s)&&s.replace(/\D/g,'').length>=6};
const own=(a,b)=>a===b;
async function hashPassword(password,salt){return (await scrypt(password,salt,64,{N:32768,r:8,p:1,maxmem:64*1024*1024})).toString('hex')}
const apkMetaCache=new Map();
export function readApkVersionMeta(apkPath){
 if(!apkPath)return{available:false,versionCode:0,versionName:'',packageName:'',size:0,updatedAt:0};
 const st=statSync(apkPath,{throwIfNoEntry:false});
 if(!st||!st.isFile())return{available:false,versionCode:0,versionName:'',packageName:'',size:0,updatedAt:0};
 const cacheKey=`${apkPath}:${st.mtimeMs}:${st.size}`;
 const hit=apkMetaCache.get(cacheKey);
 if(hit)return hit;
 let versionCode=1,versionName='1.0.0',packageName='com.steptogether.app';
 try{
  const buf=readFileSync(apkPath);
  if(buf.length>=30&&buf.readUInt32LE(0)===0x04034b50){
   let eocd=-1;
   const minOff=Math.max(0,buf.length-65558);
   for(let i=buf.length-22;i>=minOff;i--){
    if(buf.readUInt32LE(i)===0x06054b50){eocd=i;break}
   }
   if(eocd>=0){
    const cdSize=buf.readUInt32LE(eocd+12),cdOff=buf.readUInt32LE(eocd+16);
    let pos=cdOff,axml=null;
    while(pos+46<=cdOff+cdSize&&pos+46<=buf.length){
     if(buf.readUInt32LE(pos)!==0x02014b50)break;
     const method=buf.readUInt16LE(pos+10),compSize=buf.readUInt32LE(pos+20);
     const nameLen=buf.readUInt16LE(pos+28),extraLen=buf.readUInt16LE(pos+30),commLen=buf.readUInt16LE(pos+32);
     const lhOff=buf.readUInt32LE(pos+42);
     const entryName=buf.subarray(pos+46,pos+46+nameLen).toString('utf8');
     if(entryName==='AndroidManifest.xml'&&lhOff+30<=buf.length&&buf.readUInt32LE(lhOff)===0x04034b50){
      const lName=buf.readUInt16LE(lhOff+26),lExtra=buf.readUInt16LE(lhOff+28);
      const dataStart=lhOff+30+lName+lExtra;
      const slice=buf.subarray(dataStart,dataStart+compSize);
      axml=method===8?inflateRawSync(slice):method===0?slice:null;
      break;
     }
     pos+=46+nameLen+extraLen+commLen;
    }
    if(axml&&axml.length>=16&&axml.readUInt16LE(0)===0x0003){
     let poolChunk=0,poolHdr=0,strCount=0,strFlags=0,stringsStart=0;
     let resIds=[];
     const strAt=idx=>{
      if(idx<0||idx>=strCount||!poolChunk)return '';
      const strOff=axml.readUInt32LE(poolChunk+poolHdr+idx*4);
      let p=stringsStart+strOff;
      if(p>=axml.length)return '';
      if(strFlags&0x100){
       const u16=axml[p];p+=(u16&0x80)?2:1;
       let bLen=axml[p];if(bLen&0x80){bLen=((bLen&0x7f)<<8)|axml[p+1];p+=2}else p+=1;
       return axml.subarray(p,p+bLen).toString('utf8');
      }
      let uLen=axml.readUInt16LE(p);
      if(uLen&0x8000){uLen=((uLen&0x7fff)<<16)|axml.readUInt16LE(p+2);p+=4}else p+=2;
      return axml.subarray(p,p+uLen*2).toString('utf16le');
     };
     let off=axml.readUInt16LE(2);
     while(off+8<=axml.length){
      const cType=axml.readUInt16LE(off),cHdr=axml.readUInt16LE(off+2),cSize=axml.readUInt32LE(off+4);
      if(cSize<8||off+cSize>axml.length)break;
      if(cType===0x0001){
       poolChunk=off;poolHdr=cHdr;
       strCount=axml.readUInt32LE(off+8);
       strFlags=axml.readUInt32LE(off+16);
       stringsStart=off+axml.readUInt32LE(off+20);
      }else if(cType===0x0180){
       const cnt=Math.floor((cSize-cHdr)/4);
       resIds=Array.from({length:cnt},(_,i)=>axml.readUInt32LE(off+cHdr+i*4));
      }else if(cType===0x0102){
       const tagName=strAt(axml.readInt32LE(off+20));
       if(tagName==='manifest'){
        const attrStart=axml.readUInt16LE(off+24),attrSize=axml.readUInt16LE(off+26),attrCount=axml.readUInt16LE(off+28);
        for(let i=0;i<attrCount;i++){
         const aOff=off+16+attrStart+i*attrSize;
         if(aOff+20>off+cSize)break;
         const nameIdx=axml.readInt32LE(aOff+4),rawIdx=axml.readInt32LE(aOff+8);
         const valType=axml[aOff+15],valData=axml.readUInt32LE(aOff+16);
         const resId=(nameIdx>=0&&nameIdx<resIds.length)?resIds[nameIdx]:0;
         const aName=strAt(nameIdx);
         if(resId===0x0101021b||aName==='versionCode')versionCode=valData;
         else if(resId===0x0101021c||aName==='versionName')versionName=rawIdx>=0?strAt(rawIdx):(valType===3?strAt(valData):String(valData));
         else if(aName==='package')packageName=rawIdx>=0?strAt(rawIdx):(valType===3?strAt(valData):packageName);
        }
        break;
       }
      }
      off+=cSize;
     }
    }
   }
  }
 }catch{}
 const out={available:true,versionCode,versionName,packageName,size:st.size,updatedAt:Math.round(st.mtimeMs)};
 if(apkMetaCache.size>8)apkMetaCache.clear();
 apkMetaCache.set(cacheKey,out);
 return out;
}
export function createHomeServer({directory=path.join(base,'data'),port=8790,host='127.0.0.1',downloadAPK,ownerDownloadAPK,ownerMacZip,mailSender,brevoApiUrl,mailDailyLimit=BREVO_DAILY_LIMIT,mailCooldownMs=RESET_COOLDOWN_MS,mailClock=()=>Date.now(),pushSender,ownerSecret=process.env.OWNER_SECRET||'',supabaseUrl=process.env.SUPABASE_URL||'',supabaseKey=process.env.SUPABASE_SERVICE_KEY||''}={}){
 let publicOrigin='';
 ensureAssetsUnpacked();
 mkdirSync(directory,{recursive:true});
 const mediaDir=path.join(directory,'media');
 mkdirSync(mediaDir,{recursive:true});
 const homeIdentity=loadIdentity(directory);
 const db=new DatabaseSync(path.join(directory,'our-stage.sqlite'));
 db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
 CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,name TEXT NOT NULL,salt TEXT NOT NULL,password_hash TEXT NOT NULL,base_role TEXT NOT NULL DEFAULT 'coach');
 CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY,user_id TEXT REFERENCES users(id),expires INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS groups(id TEXT PRIMARY KEY,owner_id TEXT REFERENCES users(id),name TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS memberships(id TEXT PRIMARY KEY,user_id TEXT REFERENCES users(id),group_id TEXT REFERENCES groups(id),role TEXT NOT NULL,child TEXT NOT NULL DEFAULT '',permissions TEXT NOT NULL DEFAULT '{}',UNIQUE(user_id,group_id,role,child));
 CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY,group_id TEXT REFERENCES groups(id),role TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,token TEXT NOT NULL UNIQUE);
 CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,group_id TEXT REFERENCES groups(id),author_id TEXT REFERENCES users(id),title TEXT NOT NULL,type TEXT NOT NULL,date TEXT NOT NULL,start TEXT NOT NULL,end TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS user_appearance(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,theme TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS password_resets(hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS native_bio_tokens(hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,created_at INTEGER NOT NULL);
 `);
 initWorkspace(db);
 initPush(db);
 initTranslationCache(db);
 initCloudSchema(db);
 ensureStoreBillingDefaults(db);
 ensureProfanityFilterDefaults(db);
 const cloudSync=createSupabaseSync(db,{supabaseUrl,supabaseKey});
 const syncTimer=setInterval(()=>void cloudSync.flush(),5000);
 syncTimer.unref();
 const push=createPushService(db,{sender:pushSender,decryptText:raw=>decryptStoredText(db,raw)});
 const webauthn=createWebAuthnService(db,fail);
 const get=(sql,...p)=>db.prepare(sql).get(...p),all=(sql,...p)=>db.prepare(sql).all(...p),run=(sql,...p)=>db.prepare(sql).run(...p);
 function getUserAppLang(uid){
  if(!uid)return '';
  try{
   const raw=get('SELECT value FROM preferences WHERE user_id=?',uid)?.value;
   const prefLang=normalizeAppLang(raw?JSON.parse(raw)?.appLang:'', '');
   if(prefLang)return prefLang;
   const subLang=normalizeAppLang(get('SELECT lang FROM push_subscriptions WHERE user_id=? ORDER BY updated_at DESC LIMIT 1',uid)?.lang,'');
   return subLang;
  }catch{return ''}
 }
 function getUserAutoTranslate(uid){
  if(!CHAT_TRANSLATION_ENABLED||!uid)return false;
  try{
   const raw=get('SELECT value FROM preferences WHERE user_id=?',uid)?.value;
   return Boolean(raw&&JSON.parse(raw)?.autoTranslate);
  }catch{return false}
 }
 function setUserAppLang(uid,rawLang,autoTranslateOpt=undefined){
  const clean=normalizeAppLang(rawLang,'');
  if(!uid)return '';
  try{
   const raw=get('SELECT value FROM preferences WHERE user_id=?',uid)?.value;
   const prefs=raw?JSON.parse(raw):{};
   let dirty=false;
   if(clean&&prefs.appLang!==clean){
    prefs.appLang=clean;
    dirty=true;
   }
   const nextAutoOpt=CHAT_TRANSLATION_ENABLED?autoTranslateOpt:(prefs.autoTranslate?false:undefined);
   if(typeof nextAutoOpt==='boolean'&&Boolean(prefs.autoTranslate)!==nextAutoOpt){
    prefs.autoTranslate=nextAutoOpt;
    dirty=true;
   }
   if(dirty){
    run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',uid,JSON.stringify(prefs));
   }
   if(clean)push.updateUserLang(uid,clean);
   const effAuto=CHAT_TRANSLATION_ENABLED&&Boolean(prefs.autoTranslate);
   for(const c of sseClients){
    if(c.userId===uid){
     if(clean)c.lang=clean;
     c.autoTranslate=effAuto;
    }
   }
  }catch{}
  return clean||getUserAppLang(uid);
 }
 const normChildLoginName=v=>String(v||'').trim().replace(/\s+/g,' ').toLowerCase();
 function resolveRootChildRow(m){
  let cur=m;
  for(let step=0;step<4&&cur;step++){
   let d={};try{d=JSON.parse(cur.details||'{}')||{}}catch{}
   const nextId=d.linkedFrom||d.sameChildOf||'';
   if(!nextId||nextId===cur.id)break;
   const nxt=get("SELECT * FROM memberships WHERE id=? AND role='parent'",nextId);
   if(!nxt)break;
   cur=nxt;
  }
  return cur;
 }
 function findChildAllGroupIds(rootChildId,fallbackGid=''){
  const gids=new Set(fallbackGid?[fallbackGid]:[]);
  for(const r of all("SELECT id,group_id,details FROM memberships WHERE role='parent'")){
   let d={};try{d=JSON.parse(r.details||'{}')||{}}catch{}
   const canon=d.linkedFrom||r.id;
   const root=d.sameChildOf||canon;
   if(r.id===rootChildId||canon===rootChildId||root===rootChildId){
    if(r.group_id)gids.add(r.group_id);
   }
  }
  return[...gids];
 }
 function filterOutBlockedRecipients(senderUid,uids){
  if(!senderUid||!Array.isArray(uids))return[];
  return uids.filter(uid=>uid&&(uid===senderUid||!getUserBlockedIds(db,uid).includes(senderUid)));
 }
 function assertDirectRoomNotBlocked(gid,ownerId,roomVal,senderUid){
  if(!roomVal?.isDirect||!senderUid)return;
  const roomUids=resolveChatRoomUserIds(db,gid,ownerId,roomVal.memberSpecs,roomVal);
  for(const peerUid of roomUids){
   if(peerUid&&peerUid!==senderUid&&isEitherUserBlocked(db,senderUid,peerUid)){
    fail(403,'user_blocked');
   }
  }
 }
 async function purgeUserAccountCompletely(rootUserId){
  const rootUser=get('SELECT * FROM users WHERE id=?',rootUserId);
  if(!rootUser)return{deleted:false};
  const deleteUids=new Set([rootUser.id]);
  const deletePhotoKeys=new Set();
  const storageFilesToPurge=new Set();
  const affectedGroupIds=new Set();
  const ownedGroups=all('SELECT id FROM groups WHERE owner_id=?',rootUser.id).map(g=>g.id);
  const myParentMemberships=all("SELECT id,group_id,details FROM memberships WHERE user_id=? AND role='parent'",rootUser.id);
  for(const pm of myParentMemberships){
   if(pm.group_id)affectedGroupIds.add(pm.group_id);
   let d={};try{d=JSON.parse(pm.details||'{}')||{}}catch{}
   const canon=d.linkedFrom||pm.id;
   const rootKey=d.sameChildOf||canon;
   const otherParentHasChild=all("SELECT id,details FROM memberships WHERE role='parent' AND user_id!=?",rootUser.id).some(or=>{
    let od={};try{od=JSON.parse(or.details||'{}')||{}}catch{}
    const oc=od.linkedFrom||or.id;
    const ork=od.sameChildOf||oc;
    return or.id===canon||oc===canon||ork===rootKey;
   });
   if(!otherParentHasChild){
    deletePhotoKeys.add('child-'+canon);
    deletePhotoKeys.add('child-'+rootKey);
    for(const cu of all('SELECT id FROM users WHERE email IN (?,?)','child-'+canon+'@invite.local','child-'+rootKey+'@invite.local')){
     deleteUids.add(cu.id);
    }
   }
  }
  for(const m of all('SELECT group_id FROM memberships WHERE user_id=?',rootUser.id)){
   if(m.group_id)affectedGroupIds.add(m.group_id);
  }
  db.exec('BEGIN IMMEDIATE');
  try{
   for(const gid of ownedGroups){
    affectedGroupIds.delete(gid);
    deletePhotoKeys.add('grpphoto-'+gid);
    for(const cr of all("SELECT id FROM annotations WHERE group_id=? AND kind='chatroom'",gid)){
     deletePhotoKeys.add('chatphoto-'+cr.id);
    }
    for(const gm of all('SELECT storage_name FROM group_media WHERE group_id=?',gid)){
     if(gm.storage_name)storageFilesToPurge.add(gm.storage_name);
    }
    run('DELETE FROM annotations WHERE group_id=?',gid);
    run('DELETE FROM group_media WHERE group_id=?',gid);
    run('DELETE FROM events WHERE group_id=?',gid);
    run('DELETE FROM invites WHERE group_id=?',gid);
    run('DELETE FROM memberships WHERE group_id=?',gid);
    run('DELETE FROM groups WHERE id=?',gid);
   }
   for(const uid of deleteUids){
    deletePhotoKeys.add('coach-'+uid);
    deletePhotoKeys.add('parent-'+uid);
    deletePhotoKeys.add('assistant-'+uid);
    deletePhotoKeys.add('student-'+uid);
    for(const gm of all('SELECT storage_name FROM group_media WHERE author_id=?',uid)){
     if(gm.storage_name)storageFilesToPurge.add(gm.storage_name);
    }
    run('DELETE FROM annotations WHERE author_id=?',uid);
    run('DELETE FROM group_media WHERE author_id=?',uid);
    run('UPDATE events SET author_id=NULL WHERE author_id=?',uid);
    run('DELETE FROM invites WHERE child_id=?',`partner:${uid}`);
    for(const pm of all('SELECT id FROM memberships WHERE user_id=?',uid)){
     run('DELETE FROM invites WHERE child_id=?',pm.id);
    }
    run('DELETE FROM memberships WHERE user_id=?',uid);
    run('DELETE FROM sessions WHERE user_id=?',uid);
    run('DELETE FROM passkeys WHERE user_id=?',uid);
    run('DELETE FROM native_bio_tokens WHERE user_id=?',uid);
    run('DELETE FROM password_resets WHERE user_id=?',uid);
    run('DELETE FROM push_subscriptions WHERE user_id=?',uid);
    run('DELETE FROM user_appearance WHERE user_id=?',uid);
    run('DELETE FROM preferences WHERE user_id=?',uid);
    run('DELETE FROM coach_subscriptions WHERE user_id=?',uid);
    run('DELETE FROM platform_settings WHERE key IN (?,?,?)','quota:'+uid,'admin_ads_off:'+uid,'adfree:'+uid);
    for(const br of all("SELECT key,value FROM platform_settings WHERE key LIKE 'iap_bind:%'")){
     try{const bo=JSON.parse(br.value||'{}');if(bo?.userId===uid)run('DELETE FROM platform_settings WHERE key=?',br.key)}catch{}
    }
   }
   for(const pk of deletePhotoKeys){
    run('DELETE FROM user_photos WHERE photo_key=?',pk);
   }
   for(const uid of deleteUids){
    run('DELETE FROM users WHERE id=?',uid);
   }
   db.exec('COMMIT');
  }catch(err){
   db.exec('ROLLBACK');
   throw err;
  }
  for(const c of [...sseClients]){
   if(deleteUids.has(c.userId)){
    sseClients.delete(c);
    try{c.res.end()}catch{}
   }
  }
  for(const sn of storageFilesToPurge){
   try{unlinkSync(path.join(mediaDir,path.basename(sn)))}catch{}
  }
  if(storageFilesToPurge.size)void cloudSync.deleteMedia([...storageFilesToPurge]);
  await cloudSync.flush();
  for(const gid of affectedGroupIds){
   broadcastToGroup(gid,{kind:'state',groupId:gid,ts:Date.now()});
  }
  return{deleted:true};
 }
 function childLoginNameVariants(u,rootRow){
  const out=new Set();
  const add=s=>{const n=normChildLoginName(s);if(n)out.add(n)};
  add(u?.name);
  if(rootRow){
   add(rootRow.child);
   let d={};try{d=JSON.parse(rootRow.details||'{}')||{}}catch{}
   if(d.firstName||d.lastName){
    add([d.firstName,d.lastName].filter(Boolean).join(' '));
    add([d.lastName,d.firstName].filter(Boolean).join(' '));
   }
  }
  return out;
 }
 async function ensureChildUserAndMemberships(rootRow,{password=''}={}){
  const childEmail=`child-${rootRow.id}@invite.local`;
  const displayName=String(rootRow.child||'').trim()||'Student';
  let cu=get('SELECT id,name,email,base_role FROM users WHERE email=?',childEmail);
  if(cu){
   if(cu.name!==displayName)run('UPDATE users SET name=? WHERE id=?',displayName,cu.id);
   if(password){
    const salt=randomBytes(16).toString('hex'),hash=await hashPassword(password,salt);
    run('UPDATE users SET salt=?,password_hash=? WHERE id=?',salt,hash,cu.id);
   }
   cu={...cu,name:displayName};
  }else{
   const uid=id();
   const salt=password?randomBytes(16).toString('hex'):token();
   const hash=await hashPassword(password||token(),salt);
   run('INSERT INTO users(id,email,name,salt,password_hash,base_role,created_at) VALUES(?,?,?,?,?,?,?)',uid,childEmail,displayName,salt,hash,'member',Date.now());
   cu={id:uid,name:displayName,email:childEmail,base_role:'member'};
  }
  if(password){
   const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',cu.id)?.value;
   const prefs=rawPrefs?JSON.parse(rawPrefs):{};
   prefs.childPasswordSet=true;
   prefs.childPasswordEnc=encryptChildPassword(db,password);
   run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',cu.id,JSON.stringify(prefs));
  }
  for(const gid of findChildAllGroupIds(rootRow.id,rootRow.group_id)){
   if(!get("SELECT 1 FROM memberships WHERE user_id=? AND group_id=? AND role='student'",cu.id,gid)){
    run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),cu.id,gid,'student','','{}');
   }
  }
  return cu;
 }
 const isPrivateOrLoopbackIp=ip=>/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|::ffff:127\.|fc|fd|fe80:)/i.test(ip);
 function resolveClientIp(req){
  const trustedProxy=Boolean(req.headers['x-forwarded-proto']==='https'||publicOrigin);
  const cf=typeof req.headers['cf-connecting-ip']==='string'?cleanCtrl(req.headers['cf-connecting-ip']).trim():'';
  if(trustedProxy&&cf&&!cf.includes(','))return cf.slice(0,80);
  const xff=typeof req.headers['x-forwarded-for']==='string'?cleanCtrl(req.headers['x-forwarded-for']):'';
  if(trustedProxy&&xff){
   const parts=xff.split(',').map(s=>s.trim()).filter(Boolean);
   for(let i=parts.length-1;i>=0;i--){
    if(!isPrivateOrLoopbackIp(parts[i]))return parts[i].slice(0,80);
   }
   if(parts.length)return parts[parts.length-1].slice(0,80);
  }
  return String(req.socket?.remoteAddress||'local').slice(0,80);
 }
 const limits=new Map();
 function limited(req,key,max){const now=Date.now(),ip=resolveClientIp(req),k=ip+':'+key;let b=limits.get(k);if(!b||b.until<now)b={until:now+600000,count:0};b.count++;limits.set(k,b);if(limits.size>10000)for(const [lk,v]of limits)if(v.until<now)limits.delete(lk);if(b.count>max)fail(429,'rate_limit')}
 const authFailures=new Map();
 function checkAuthFailureLock(targetKey,maxFailures=10){
  if(!targetKey)return;
  const now=Date.now(),entry=authFailures.get(targetKey);
  if(entry&&entry.until>now&&entry.count>=maxFailures)fail(429,'rate_limit');
  if(entry&&entry.until<=now)authFailures.delete(targetKey);
 }
 function recordAuthFailure(targetKey,maxFailures=10,windowMs=600000){
  if(!targetKey)return;
  const now=Date.now();
  let entry=authFailures.get(targetKey);
  if(!entry||entry.until<=now)entry={count:0,until:now+windowMs};
  entry.count++;
  authFailures.set(targetKey,entry);
  if(authFailures.size>10000)for(const [k,v]of authFailures)if(v.until<=now)authFailures.delete(k);
  if(entry.count>=maxFailures)fail(429,'rate_limit');
 }
 function clearAuthFailures(targetKey){if(targetKey)authFailures.delete(targetKey)}
 function getOwnerPwVer(){return String(get("SELECT value FROM platform_settings WHERE key='owner_pw_ver'")?.value||'0')}
 function signOwnerToken(expMs){const ver=getOwnerPwVer(),payload=`${ver}:${expMs}`,sig=createHmac('sha256',ownerSecret).update('owner:'+payload).digest('base64url');return`${payload}.${sig}`}
 function verifyOwnerCookie(req){if(!ownerSecret||ownerSecret.length<8)return false;const raw=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('st_owner='))?.slice(9);if(!raw||!raw.includes('.'))return false;const [payload,sig]=raw.split('.',2);const curVer=getOwnerPwVer();let ver='0',expStr=payload;if(payload.includes(':'))[ver,expStr]=payload.split(':',2);if(ver!==curVer)return false;const exp=Number(expStr);if(!Number.isFinite(exp)||exp<=Date.now())return false;const expected=createHmac('sha256',ownerSecret).update('owner:'+payload).digest('base64url');if(sig.length!==expected.length)return false;return timingSafeEqual(Buffer.from(sig),Buffer.from(expected))}
 function getOwnerRecoveryEmail(){const v=String(get("SELECT value FROM platform_settings WHERE key='owner_recovery_email'")?.value||DEFAULT_OWNER_EMAIL).trim().toLowerCase();return v||DEFAULT_OWNER_EMAIL}
 function maskOwnerEmail(em){const s=String(em||'').trim();const at=s.indexOf('@');if(at<=0)return'';const loc=s.slice(0,at),dom=s.slice(at);if(loc.length<=3)return loc[0]+'***'+dom;return loc.slice(0,2)+'***'+loc.slice(-2)+dom}
 async function verifyOwnerSecretCandidate(cand){
  const pwHash=String(get("SELECT value FROM platform_settings WHERE key='owner_pw_hash'")?.value||'');
  const pwSalt=String(get("SELECT value FROM platform_settings WHERE key='owner_pw_salt'")?.value||'');
  if(pwHash&&pwSalt){
   const derived=await hashPassword(String(cand||''),pwSalt);
   if(derived.length!==pwHash.length)return false;
   return timingSafeEqual(Buffer.from(derived,'hex'),Buffer.from(pwHash,'hex'));
  }
  return timingSafeEqual(createHash('sha256').update(String(cand||'')).digest(),createHash('sha256').update(ownerSecret).digest());
 }
 function readOwnerBioTokens(){
  try{
   const enc=get("SELECT value FROM platform_settings WHERE key='owner_bio_tokens_enc'")?.value||'';
   if(!enc)return[];
   const arr=JSON.parse(decryptStoredText(db,enc)||'[]');
   return Array.isArray(arr)?arr.filter(x=>x&&typeof x.hash==='string'):[];
  }catch{return[]}
 }
 function writeOwnerBioTokens(list){
  run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_bio_tokens_enc',?)",list.length?encryptStoredText(db,JSON.stringify(list)):'');
 }
 function issueOwnerCookieHeader(req,seconds=86400*14){
  const tok=signOwnerToken(Date.now()+seconds*1000),secure=isSecureReq(req);
  return{'Set-Cookie':`st_owner=${tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${seconds}${secure?'; Secure':''}`};
 }
 function requireCoachPaid(user){const sub=evaluateCoachSubscription(db,user);if(!sub.allowed)fail(402,'subscription_required',{status:sub.status,priceLabel:sub.priceLabel,paymentContact:sub.paymentContact,email:user.email,storeBilling:getPublicStoreBillingCatalog(db,user)});return sub}
 function identity(req){const raw=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('ourstage='))?.slice(9);if(!raw)return null;const row=get('SELECT u.id,u.name,u.email,u.base_role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=? AND s.expires>?',digest(raw),Date.now());return row||null}
 function groupAccess(user,group){const g=get('SELECT * FROM groups WHERE id=?',group);if(!g)fail(404,'not_found');if(g.owner_id===user.id)return{g,role:'coach',permissions:Object.fromEntries(rights.map(k=>[k,true]))};const members=all('SELECT * FROM memberships WHERE user_id=? AND group_id=?',user.id,group);if(!members.length)fail(403,'forbidden');const helper=members.find(m=>m.role==='assistant');return{g,role:helper?'assistant':members[0].role,permissions:helper?JSON.parse(helper.permissions):{}}}
 const needUser=req=>identity(req)||fail(401,'sign_in');
 function response(res,status,value,extra={}){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...extra});res.end(JSON.stringify(value))}
 async function body(req,maxBytes=32768){if(!req.headers['content-type']?.startsWith('application/json'))fail(415,'json_required');let text='';for await(const c of req){text+=c;if(Buffer.byteLength(text)>maxBytes)fail(413,'too_large')}try{return JSON.parse(text||'{}',(k,val)=>(k==='__proto__'||k==='constructor'||k==='prototype')?undefined:(typeof val==='string'?cleanCtrl(val):val))}catch{fail(400,'invalid')}}
 function photoAccess(user,photoKey,write){
  if(!/^(coach|assistant|parent|child|student|grpphoto|chatphoto)-[a-zA-Z0-9_-]{1,155}$/.test(photoKey))return false;
  if(photoKey.startsWith('grpphoto-')){
   const gid=photoKey.slice(9);
   const g=get('SELECT id,owner_id FROM groups WHERE id=?',gid);
   if(!g)return false;
   if(write)return g.owner_id===user.id;
   if(g.owner_id===user.id)return true;
   return Boolean(get('SELECT 1 FROM memberships WHERE group_id=? AND user_id=?',gid,user.id));
  }
  if(photoKey.startsWith('chatphoto-')){
   const cid=photoKey.slice(10);
   const row=get("SELECT id,group_id,author_id,value FROM annotations WHERE id=? AND kind='chatroom'",cid);
   if(!row)return false;
   const g=get('SELECT id,owner_id FROM groups WHERE id=?',row.group_id);
   if(!g)return false;
   if(g.owner_id!==user.id&&!get('SELECT 1 FROM memberships WHERE group_id=? AND user_id=?',g.id,user.id))return false;
   let rv={};try{rv=JSON.parse(row.value||'{}')||{}}catch{}
   if(!isUserInChatRoom(db,g.id,g.owner_id,rv,user))return false;
   if(write){
    if(rv.isDirect)return false;
    const lcPerms=getLinkedChildPermissions(db,user);
    if(lcPerms&&!lcPerms.allowChat)return false;
    const creatorId=rv.createdBy||row.author_id||'';
    return Boolean(creatorId&&creatorId===user.id);
   }
   return true;
  }
  if(photoKey.startsWith('coach-')){
   const uid=photoKey.slice(6);
   if(write)return user.id===uid&&user.base_role==='coach';
   if(user.id===uid)return true;
   return Boolean(get('SELECT 1 FROM memberships m JOIN groups g ON g.id=m.group_id WHERE m.user_id=? AND g.owner_id=?',user.id,uid));
  }
  if(photoKey.startsWith('assistant-')){
   const aid=photoKey.slice(10);
   if(write)return user.id===aid;
   if(user.id===aid)return true;
   return Boolean(get('SELECT 1 FROM memberships a JOIN groups g ON g.id=a.group_id WHERE a.user_id=? AND a.role=? AND (g.owner_id=? OR EXISTS(SELECT 1 FROM memberships m WHERE m.group_id=g.id AND m.user_id=?))',aid,'assistant',user.id,user.id));
  }
  if(photoKey.startsWith('parent-')){
   const pid=photoKey.slice(7);
   if(write)return user.id===pid;
   if(user.id===pid)return true;
   return Boolean(get('SELECT 1 FROM memberships p JOIN groups g ON g.id=p.group_id WHERE p.user_id=? AND p.role=? AND (g.owner_id=? OR EXISTS(SELECT 1 FROM memberships v WHERE v.group_id=g.id AND v.user_id=?))',pid,'parent',user.id,user.id));
  }
  if(photoKey.startsWith('child-')){
   const mid=photoKey.slice(6);
   const m=get('SELECT m.*,g.owner_id FROM memberships m JOIN groups g ON g.id=m.group_id WHERE m.id=? AND m.role=?',mid,'parent');
   if(!m){
    if(!write&&user.base_role==='coach'){
     return all("SELECT value FROM annotations WHERE kind='archive' AND author_id=?",user.id).some(a=>{try{return JSON.parse(a.value||'{}').photoKey===photoKey}catch{return false}});
    }
    return false;
   }
   let mDet={};try{mDet=JSON.parse(m.details||'{}')||{}}catch{}
   const sameChildOf=mDet.sameChildOf||'';
   const cAge=computeAgeYears(mDet.birthDate);
   const cGraduated=cAge!==null&&cAge>=18;
   const cPerms=cGraduated?normalizeChildPermissions({}):normalizeChildPermissions(mDet.childPermissions);
   const isChildUser=user.email==='child-'+mid+'@invite.local'||(Boolean(sameChildOf)&&user.email==='child-'+sameChildOf+'@invite.local');
   const isPartnerParent=m.user_id!==user.id&&all('SELECT details FROM memberships WHERE user_id=? AND group_id=? AND role=?',user.id,m.group_id,'parent').some(r=>{try{return JSON.parse(r.details||'{}').linkedFrom===mid}catch{return false}});
   const isOwnParent=m.user_id===user.id||isPartnerParent;
   if(write){
    if(isChildUser&&!cGraduated&&!cPerms.allowPhotoChange)return false;
    return isOwnParent||isChildUser;
   }
   if(isOwnParent)return true;
   if(!cGraduated&&!cPerms.showPhoto)return false;
   if(isChildUser||m.owner_id===user.id)return true;
   return Boolean(get('SELECT 1 FROM memberships WHERE user_id=? AND group_id=?',user.id,m.group_id));
  }
  const sid=photoKey.slice(8);
  if(write)return user.id===sid;
  if(user.id===sid)return true;
  if(get('SELECT 1 FROM memberships m JOIN groups g ON g.id=m.group_id WHERE m.user_id=? AND m.role=? AND (g.owner_id=? OR EXISTS(SELECT 1 FROM memberships a WHERE a.group_id=g.id AND a.user_id=?))',sid,'student',user.id,user.id))return true;
  if(user.base_role==='coach')return all("SELECT value FROM annotations WHERE kind='archive' AND author_id=?",user.id).some(a=>{try{return JSON.parse(a.value||'{}').photoKey===photoKey}catch{return false}});
  return false;
 }
 function eventFields(b){const title=str(b.title),type=str(b.type,100),date=str(b.date,10),start=str(b.start,5),end=str(b.end,5),isStd=['lesson','performance','reminder','other'].includes(type),customType=b.customType===true&&!isStd&&type.length>0;if(!title||(!isStd&&!customType)||!/^\d{4}-\d{2}-\d{2}$/.test(date)||!Number.isFinite(Date.parse(date))||new Date(date).toISOString().slice(0,10)!==date||!/^([01]\d|2[0-3]):[0-5]\d$/.test(start)||!/^([01]\d|2[0-3]):[0-5]\d$/.test(end)||end<=start)fail(400,'invalid_event');return{title,type,customType,date,start,end}}
 function isSecureReq(req){return req.headers['x-forwarded-proto']==='https'||Boolean(publicOrigin&&(req.headers.origin===publicOrigin||req.headers.host===new URL(publicOrigin).host))}
 function session(req,res,user,days=30){const raw=token(),seconds=86400*days;run('DELETE FROM sessions WHERE expires<?',Date.now());run('INSERT INTO sessions VALUES(?,?,?)',digest(raw),user.id,Date.now()+seconds*1000);void cloudSync.flush();const secure=isSecureReq(req);response(res,200,{user},{'Set-Cookie':`ourstage=${raw}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${seconds}${secure?'; Secure':''}`})}
 const sseClients=new Set();
 const SSE_PAD=': '+' '.repeat(1024);
 const ssePingTimer=setInterval(()=>{const hb=': ping '+' '.repeat(256)+'\n\n';for(const c of sseClients){try{c.res.write(hb)}catch{sseClients.delete(c)}}},12000);
 if(typeof ssePingTimer.unref==='function')ssePingTimer.unref();
 function formatLocalDayKey(ms){
  const d=new Date(ms);
  return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;
 }
 function parsePollDeadlineInput(b,nowMs,requireFuture=false){
  const hasDeadline=b?.hasDeadline===true;
  if(!hasDeadline)return{hasDeadline:false,deadlineDate:'',deadlineTime:'',deadlineMs:0};
  const deadlineDate=str(b?.deadlineDate,10);
  const deadlineTime=str(b?.deadlineTime,5)||'23:59';
  if(!/^\d{4}-\d{2}-\d{2}$/.test(deadlineDate)||!/^([01]\d|2[0-3]):[0-5]\d$/.test(deadlineTime))fail(400,'invalid_deadline');
  const utcRef=Date.parse(`${deadlineDate}T${deadlineTime}:00Z`);
  if(!Number.isFinite(utcRef))fail(400,'invalid_deadline');
  const clientMs=Number(b?.deadlineMs)||0;
  const deadlineMs=(Number.isFinite(clientMs)&&clientMs>0&&Math.abs(clientMs-utcRef)<=26*3600*1000)?Math.trunc(clientMs):utcRef;
  if(requireFuture&&deadlineMs<=nowMs)fail(400,'deadline_past');
  return{hasDeadline:true,deadlineDate,deadlineTime,deadlineMs};
 }
 let pollSweepBusy=false;
 async function runPollReminderSweep(nowMs=Date.now()){
  if(pollSweepBusy)return{remindedUsers:0,pollsChecked:0};
  pollSweepBusy=true;
  try{
   const dayKey=formatLocalDayKey(nowMs);
   const rows=all("SELECT id,group_id,author_id,value FROM annotations WHERE kind='message' AND value LIKE '%pollEnc%'");
   if(!rows.length)return{remindedUsers:0,pollsChecked:0};
   const seenCheck=db.prepare('SELECT 1 FROM push_sent_log WHERE dedup_key=?');
   const seenInsert=db.prepare('INSERT OR IGNORE INTO push_sent_log(dedup_key,sent_at) VALUES(?,?)');
   let remindedUsers=0;
   let pollsChecked=0;
   for(const row of rows){
    let mv={};try{mv=JSON.parse(row.value||'{}')||{}}catch{continue}
    if(!mv.pollEnc)continue;
    let rawPoll=null;try{rawPoll=JSON.parse(decryptStoredText(db,mv.pollEnc)||'null')}catch{rawPoll=null}
    if(!rawPoll||!Array.isArray(rawPoll.options))continue;
    pollsChecked++;
    if(!rawPoll.dailyRemind)continue;
    if(rawPoll.closedManual)continue;
    if(rawPoll.hasDeadline&&Number(rawPoll.deadlineMs)>0&&nowMs>=Number(rawPoll.deadlineMs))continue;
    if(rawPoll.createdDay&&rawPoll.createdDay===dayKey)continue;
    const g=get('SELECT id,owner_id,name FROM groups WHERE id=?',row.group_id);
    if(!g)continue;
    let eligibleUids=[];
    let chatTitle='';
    if(mv.chatId){
     const rRow=get("SELECT value FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",mv.chatId,g.id);
     if(!rRow)continue;
     let rv={};try{rv=JSON.parse(rRow.value||'{}')||{}}catch{continue}
     chatTitle=str(rv.title,100);
     eligibleUids=resolveChatRoomUserIds(db,g.id,g.owner_id,rv.memberSpecs,rv);
    }else{
     eligibleUids=push.getGroupMemberUserIds(g.id);
    }
    const deletedForSet=new Set(Array.isArray(mv.deletedFor)?mv.deletedFor:[]);
    eligibleUids=[...new Set(eligibleUids.filter(uid=>{
     if(!uid||deletedForSet.has(uid))return false;
     const uRow=get('SELECT id,email FROM users WHERE id=?',uid);
     if(!uRow)return false;
     const lc=getLinkedChildPermissions(db,uRow);
     if(lc&&!lc.allowChat)return false;
     return true;
    }))];
    if(!eligibleUids.length)continue;
    const votedSet=new Set(rawPoll.options.flatMap(o=>Array.isArray(o?.voterIds)?o.voterIds:[]));
    const nonVoters=eligibleUids.filter(uid=>!votedSet.has(uid));
    if(!nonVoters.length)continue;
    const roomLabel=chatTitle?chatTitle+(g.name?' · '+g.name:''):(g.name||'');
    for(const uid of nonVoters){
     const dedupKey=`pollrem:${uid}:${row.id}:${dayKey}`;
     if(seenCheck.get(dedupKey))continue;
     seenInsert.run(dedupKey,nowMs);
     remindedUsers++;
     broadcastToUsers([uid],{kind:'poll-reminder',groupId:g.id,groupName:g.name||'',chatId:mv.chatId||'',chatTitle,pollId:row.id,question:rawPoll.question||'',ts:nowMs});
     await push.sendToUsers([uid],lang=>({
      title:'🔔 '+pushText(lang,'pollRemindTitle')+(roomLabel?' · '+roomLabel:''),
      body:'📊 '+(rawPoll.question||''),
      url:'/app/?ntf='+encodeURIComponent(`msg|${row.id}|${g.id}|${mv.chatId||''}`),
      ntf:`msg|${row.id}|${g.id}|${mv.chatId||''}`,
      tag:`pollrem-${row.id}-${dayKey}`
     })).catch(()=>{});
    }
   }
   return{remindedUsers,pollsChecked};
  }finally{
   pollSweepBusy=false;
  }
 }
 const pollRemindTimer=setInterval(()=>void runPollReminderSweep().catch(()=>{}),60000);
 if(typeof pollRemindTimer.unref==='function')pollRemindTimer.unref();
 const safeMailDailyLimit=Math.max(1,Number(mailDailyLimit)||BREVO_DAILY_LIMIT);
 const safeMailCooldownMs=Math.max(0,Number(mailCooldownMs??RESET_COOLDOWN_MS));
 const getMailDeliver=()=>mailSender||(payload=>sendBrevoOrConfiguredMail({db,decryptText:raw=>decryptStoredText(db,raw),directory,brevoApiUrl,...payload}));
 const isMailSystemConfigured=()=>{
  if(mailSender)return true;
  const cloudCfg=getCloudMailConfig(db,{decryptText:raw=>decryptStoredText(db,raw)});
  if(cloudCfg.configured)return true;
  return Boolean(statSync(path.join(directory,'registration-mail.local.json'),{throwIfNoEntry:false})?.isFile());
 };
 let mailQueueBusy=false;
 async function runMailQueueSweep(){
  if(mailQueueBusy)return{processed:0,remaining:0};
  mailQueueBusy=true;
  try{
   if(!isMailSystemConfigured())return{processed:0,remaining:0};
   const nowMs=mailClock();
   const today=utcDayKey(nowMs);
   const qState=readMailQuotaState(db,{decryptText:raw=>decryptStoredText(db,raw),nowMs});
   if(!qState.queue.length||qState.quotaHitDay===today||qState.sentToday>=safeMailDailyLimit){
    return{processed:0,remaining:qState.queue.length};
   }
   const deliver=getMailDeliver();
   let processed=0,changed=false;
   const maxBatch=Math.min(10,safeMailDailyLimit-qState.sentToday);
   for(let step=0;step<maxBatch&&qState.queue.length>0;step++){
    if(qState.sentToday>=safeMailDailyLimit||qState.quotaHitDay===today)break;
    const item=qState.queue[0];
    const u=get('SELECT id,email,name FROM users WHERE id=?',item.userId);
    if(!u||String(u.email||'').toLowerCase().endsWith('@invite.local')){
     qState.queue.shift();
     changed=true;
     continue;
    }
    const rawToken=token();
    const tokenHash=digest(rawToken);
    const sendNowMs=mailClock();
    run('DELETE FROM password_resets WHERE user_id=? OR expires<?',u.id,sendNowMs);
    run('INSERT INTO password_resets(hash,user_id,expires,used) VALUES(?,?,?,0)',tokenHash,u.id,sendNowMs+86400000);
    const addr=server.address();
    const fallbackOrigin=`http://${host==='0.0.0.0'?'127.0.0.1':host}:${(addr&&typeof addr==='object'?addr.port:port)||8790}`;
    const baseOrig=publicOrigin||item.baseOrigin||fallbackOrigin;
    const resetUrl=baseOrig.replace(/\/+$/,'')+'/?reset='+rawToken;
    const reqLang=normalizeAppLang(item.lang,'')||getUserAppLang(u.id)||'ru';
    const mailCopy=buildPasswordResetEmail({lang:reqLang,name:u.name,resetUrl});
    try{
     const delivery=await deliver({to:u.email,toName:u.name,subject:mailCopy.subject,text:mailCopy.text,html:mailCopy.html});
     if(delivery&&delivery.configured===false){
      run('DELETE FROM password_resets WHERE hash=?',tokenHash);
      break;
     }
     qState.queue.shift();
     qState.sentToday+=1;
     qState.recentByUser[u.id]=sendNowMs;
     processed+=1;
     changed=true;
    }catch(err){
     run('DELETE FROM password_resets WHERE hash=?',tokenHash);
     if(isBrevoQuotaError(err)){
      qState.quotaHitDay=today;
      changed=true;
     }
     break;
    }
   }
   if(changed){
    writeMailQuotaState(db,qState,{encryptText:raw=>encryptStoredText(db,raw)});
    await cloudSync.flush();
   }
   return{processed,remaining:qState.queue.length};
  }finally{
   mailQueueBusy=false;
  }
 }
 const mailQueueTimer=setInterval(()=>void runMailQueueSweep().catch(()=>{}),15000);
 if(typeof mailQueueTimer.unref==='function')mailQueueTimer.unref();
 let mediaSweepBusy=false;
 async function runMediaRetentionSweep(nowOverride){
  if(mediaSweepBusy)return{deletedCount:0,retentionDays:30};
  mediaSweepBusy=true;
  try{
   const rawDays=Number(get("SELECT value FROM platform_settings WHERE key='media_retention_days'")?.value??'30');
   const retentionDays=Number.isFinite(rawDays)&&rawDays>=0?Math.min(3650,Math.trunc(rawDays)):30;
   if(retentionDays<=0)return{deletedCount:0,retentionDays:0};
   const nowMs=Number(nowOverride)>0?Number(nowOverride):Date.now();
   const cutoffMs=nowMs-retentionDays*86400*1000;
   const expiredRows=all('SELECT id,group_id,storage_name,created_at FROM group_media WHERE created_at>0 AND (CASE WHEN created_at<100000000000 THEN created_at*1000 ELSE created_at END)<=?',cutoffMs);
   if(!expiredRows.length)return{deletedCount:0,retentionDays};
   const touchedGroups=new Set();
   for(const row of expiredRows){
    run('DELETE FROM group_media WHERE id=?',row.id);
    for(const mRow of all("SELECT id,value FROM annotations WHERE group_id=? AND kind='message'",row.group_id)){
     let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
     if(mv.mediaId===row.id)run("DELETE FROM annotations WHERE id=? AND group_id=? AND kind='message'",mRow.id,row.group_id);
    }
    if(row.storage_name){
     try{unlinkSync(path.join(mediaDir,path.basename(row.storage_name)))}catch{}
     await cloudSync.deleteMedia(row.storage_name).catch(()=>{});
    }
    if(row.group_id)touchedGroups.add(row.group_id);
   }
   await cloudSync.flush();
   for(const gid of touchedGroups){
    broadcastToGroup(gid,{kind:'media-retention',groupId:gid,ts:nowMs});
   }
   return{deletedCount:expiredRows.length,retentionDays};
  }finally{
   mediaSweepBusy=false;
  }
 }
 const mediaRetentionTimer=setInterval(()=>void runMediaRetentionSweep().catch(()=>{}),30*60*1000);
 if(typeof mediaRetentionTimer.unref==='function')mediaRetentionTimer.unref();
 const extKeepAliveUrl=String(process.env.RENDER_EXTERNAL_URL||'').trim().replace(/\/+$/,'');
 if(extKeepAliveUrl.startsWith('https://')){
  const kaTimer=setInterval(()=>{fetch(extKeepAliveUrl+'/api/health',{signal:AbortSignal.timeout(8000)}).catch(()=>{})},9*60*1000);
  if(typeof kaTimer.unref==='function')kaTimer.unref();
 }
 function broadcastToUsers(userIds,payload,excludeUserId=''){
  if(!sseClients.size)return;
  const targets=new Set((userIds||[]).filter(uid=>uid&&uid!==excludeUserId));
  if(!targets.size)return;
  const matching=[];
  for(const c of sseClients){
   if(targets.has(c.userId))matching.push(c);
  }
  if(!matching.length)return;
  const hasTranslatable=Boolean(payload?.msg?.text||payload?.notice?.title||payload?.notice?.text);
  if(!hasTranslatable){
   const frame=`event: sync\ndata: ${JSON.stringify(payload)}\n${SSE_PAD}\n\n`;
   for(const c of matching){
    try{c.res.write(frame)}catch{sseClients.delete(c)}
   }
   return;
  }
  const isStickerMsg=Boolean(payload?.msg?.text&&String(payload.msg.text).includes('[ST_STICKER:'));
  const srcLang=normalizeAppLang(payload.actorLang||'','');
  const stickerPreviewFrame=isStickerMsg?`event: sync\ndata: ${JSON.stringify({...payload,msg:{...payload.msg,trText:formatClubStickerPreview(payload.msg.text,srcLang||'en')}})}\n${SSE_PAD}\n\n`:'';
  const byLang=new Map();
  const rawClients=[];
  for(const c of matching){
   const wantTr=typeof c.autoTranslate==='boolean'?c.autoTranslate:getUserAutoTranslate(c.userId);
   const cl=wantTr?(c.lang||getUserAppLang(c.userId)||''):'';
   if(!cl||isStickerMsg){
    rawClients.push(c);
    continue;
   }
   if(!byLang.has(cl))byLang.set(cl,[]);
   byLang.get(cl).push(c);
  }
  if(rawClients.length){
   const rawFrame=`event: sync\ndata: ${JSON.stringify(payload)}\n${SSE_PAD}\n\n`;
   for(const c of rawClients){
    try{c.res.write((c.isNativeBg&&stickerPreviewFrame)?stickerPreviewFrame:rawFrame)}catch{sseClients.delete(c)}
   }
  }
  for(const [cl,clients] of byLang.entries()){
   if(!cl||(srcLang&&cl===srcLang)){
    const frame=`event: sync\ndata: ${JSON.stringify(payload)}\n${SSE_PAD}\n\n`;
    for(const c of clients){
     try{c.res.write(frame)}catch{sseClients.delete(c)}
    }
    continue;
   }
   (async()=>{
    let locPayload=payload;
    try{
     if(payload.msg?.text){
      const tr=await translateText(db,payload.msg.text,cl,{sourceLang:srcLang});
      if(tr&&tr!==payload.msg.text)locPayload={...payload,targetLang:cl,msg:{...payload.msg,trText:tr}};
     }else if(payload.notice){
      const [trT,trB]=await Promise.all([
       payload.notice.title?translateText(db,payload.notice.title,cl,{sourceLang:srcLang}):'',
       payload.notice.text?translateText(db,payload.notice.text,cl,{sourceLang:srcLang}):''
      ]);
      locPayload={...payload,targetLang:cl,notice:{...payload.notice,trTitle:trT||payload.notice.title,trText:trB||payload.notice.text}};
     }
    }catch{}
    const frame=`event: sync\ndata: ${JSON.stringify(locPayload)}\n${SSE_PAD}\n\n`;
    for(const c of clients){
     try{c.res.write(frame)}catch{sseClients.delete(c)}
    }
   })();
  }
 }
 function broadcastToGroup(groupId,payload,excludeUserId=''){
  if(!groupId||!sseClients.size)return;
  broadcastToUsers(push.getGroupMemberUserIds(groupId),payload,excludeUserId);
 }
 function markUsersChatDelivered(userIds,chatKey,tsMs=Date.now()){
  const key=String(chatKey||'').trim();
  if(!key)return[];
  const updated=[];
  for(const uid of [...new Set((userIds||[]).filter(Boolean))]){
   const rawP=get('SELECT value FROM preferences WHERE user_id=?',uid)?.value;
   let pr={};try{pr=rawP?JSON.parse(rawP):{}}catch{pr={}}
   const delMap=(pr.chatDeliveredAt&&typeof pr.chatDeliveredAt==='object'&&!Array.isArray(pr.chatDeliveredAt))?pr.chatDeliveredAt:{};
   const prev=Math.max(Number(delMap[key]||0),Number(delMap.__all__||0));
   if(tsMs>prev){
    delMap[key]=tsMs;
    pr.chatDeliveredAt=delMap;
    run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',uid,JSON.stringify(pr));
    updated.push(uid);
   }
  }
  return updated;
 }
 function acknowledgeIncomingDeliveryOnSync(viewerUser){
  if(!viewerUser?.id)return;
  const rawP=get('SELECT value FROM preferences WHERE user_id=?',viewerUser.id)?.value;
  let pr={};try{pr=rawP?JSON.parse(rawP):{}}catch{pr={}}
  const delMap=(pr.chatDeliveredAt&&typeof pr.chatDeliveredAt==='object'&&!Array.isArray(pr.chatDeliveredAt))?pr.chatDeliveredAt:{};
  const prevAll=Number(delMap.__all__||0);
  const viewerGroups=all('SELECT id,owner_id FROM groups WHERE owner_id=? UNION SELECT g.id,g.owner_id FROM memberships m JOIN groups g ON g.id=m.group_id WHERE m.user_id=?',viewerUser.id,viewerUser.id);
  if(!viewerGroups.length)return;
  const notifyAuthors=new Map();
  const touchedKeys=new Set();
  let maxNewTs=0;
  for(const g of viewerGroups){
   const roomMemberCache=new Map();
   for(const mRow of all("SELECT id,author_id,value FROM annotations WHERE group_id=? AND kind='message'",g.id)){
    if(!mRow.author_id||mRow.author_id===viewerUser.id)continue;
    let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{continue}
    const msgTs=Date.parse(mv.createdAt||mv.date||'')||0;
    if(msgTs<=prevAll)continue;
    const cid=mv.chatId||'';
    const key=cid||g.id;
    if(msgTs<=Number(delMap[key]||0))continue;
    if(Array.isArray(mv.deletedFor)&&mv.deletedFor.includes(viewerUser.id))continue;
    if(isEitherUserBlocked(db,viewerUser.id,mRow.author_id))continue;
    if(cid){
     if(!roomMemberCache.has(cid)){
      const rRow=get("SELECT value FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",cid,g.id);
      let rv=null;try{rv=rRow?JSON.parse(rRow.value||'{}'):null}catch{rv=null}
      roomMemberCache.set(cid,Boolean(rv&&isUserInChatRoom(db,g.id,g.owner_id,rv,viewerUser)));
     }
     if(!roomMemberCache.get(cid))continue;
    }
    if(msgTs>maxNewTs)maxNewTs=msgTs;
    touchedKeys.add(key);
    if(!notifyAuthors.has(mRow.author_id))notifyAuthors.set(mRow.author_id,new Set());
    notifyAuthors.get(mRow.author_id).add(key);
   }
  }
  if(!touchedKeys.size)return;
  const ackTs=Math.max(Date.now(),maxNewTs);
  delMap.__all__=Math.max(prevAll,ackTs);
  for(const k of touchedKeys)delMap[k]=Math.max(Number(delMap[k]||0),ackTs);
  pr.chatDeliveredAt=delMap;
  run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',viewerUser.id,JSON.stringify(pr));
  void cloudSync.flush();
  for(const [authorId,keySet] of notifyAuthors.entries()){
   broadcastToUsers([authorId],{kind:'chat-receipt',keys:[...keySet],deliveredAt:ackTs,readAt:0,actorId:viewerUser.id,ts:ackTs});
  }
 }
 function rescueOrphanedChatRoomOnSend(gid,ownerId,chatId,roomVal,senderUser,nowIso){
  if(!chatId||!roomVal||!Array.isArray(roomVal.leftBy)||!roomVal.leftBy.length)return roomVal;
  if(roomVal.isDirect){
   const next={...roomVal,leftBy:[],updatedAt:nowIso};
   run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(next),chatId);
   return next;
  }
  const activeOthers=resolveChatRoomUserIds(db,gid,ownerId,roomVal.memberSpecs,roomVal).filter(uid=>uid&&uid!==senderUser.id);
  if(activeOthers.length>0)return roomVal;
  const restoredSpecs=[];
  for(const leftUid of roomVal.leftBy){
   if(!leftUid||leftUid===senderUser.id||isEitherUserBlocked(db,senderUser.id,leftUid))continue;
   const uRow=get('SELECT id,email FROM users WHERE id=?',leftUid);
   if(uRow){
    for(const sp of viewerOwnChatSpecs(db,gid,uRow))restoredSpecs.push(sp);
   }
  }
  if(!restoredSpecs.length)return roomVal;
  const mergedSpecs=sanitizeChatMemberSpecs(db,gid,ownerId,[...(Array.isArray(roomVal.memberSpecs)?roomVal.memberSpecs:[]),...restoredSpecs],{actorRole:'coach',includeOwner:true});
  const next={...roomVal,memberSpecs:mergedSpecs,leftBy:[],updatedAt:nowIso};
  run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(next),chatId);
  return next;
 }
 function formatDateForUserLang(ms,rawLang){
  const n=Number(ms||0);
  if(!Number.isFinite(n)||n<=0)return '';
  const tl=normalizeAppLang(rawLang,'ru');
  try{
   return new Intl.DateTimeFormat(tl,{day:'2-digit',month:'2-digit',year:'numeric'}).format(new Date(n));
  }catch{
   const d=new Date(n);
   return `${String(d.getDate()).padStart(2,'0')}.${String(d.getMonth()+1).padStart(2,'0')}.${d.getFullYear()}`;
  }
 }
 async function localizeOwnerBroadcastForLang(bc,rawLang){
  if(!bc||(!bc.title&&!bc.text))return bc;
  const tl=normalizeAppLang(rawLang,'ru');
  if(!bc.active)return{...bc,lang:tl};
  if(tl==='ru')return{...bc,rawTitle:bc.title,rawText:bc.text,lang:'ru'};
  const [trTitle,trText]=await Promise.all([
   bc.title?translateText(db,bc.title,tl,{sourceLang:'ru',forceTranslate:true}):'',
   bc.text?translateText(db,bc.text,tl,{sourceLang:'ru',forceTranslate:true}):''
  ]);
  return{
   ...bc,
   rawTitle:bc.title,
   rawText:bc.text,
   title:trTitle||bc.title,
   text:trText||bc.text,
   lang:tl
  };
 }
 async function localizeOwnerGiftNoticeForLang(gn,rawLang){
  if(!gn||!gn.id)return null;
  const tl=normalizeAppLang(rawLang,'ru');
  const dateStr=formatDateForUserLang(gn.expiresAt,tl);
  const title=pushText(tl,'ownerGiftTitle');
  const bodyTxt=pushText(tl,'ownerGiftBodyFmt').replace('{0}',dateStr);
  const rawNote=String(gn.note||'').trim();
  const trNote=rawNote?(tl==='ru'?rawNote:(await translateText(db,rawNote,tl,{sourceLang:'ru',forceTranslate:true})||rawNote)):'';
  return{
   ...gn,
   rawNote,
   title,
   body:bodyTxt,
   note:trNote,
   expiresFormatted:dateStr,
   lang:tl
  };
 }
 async function localizeCoachSubscriptionForLang(coachSub,rawLang){
  if(!coachSub)return coachSub;
  const tl=normalizeAppLang(rawLang,'ru');
  const [ownerBroadcast,ownerGiftNotice]=await Promise.all([
   coachSub.ownerBroadcast?localizeOwnerBroadcastForLang(coachSub.ownerBroadcast,tl):coachSub.ownerBroadcast,
   coachSub.ownerGiftNotice?localizeOwnerGiftNoticeForLang(coachSub.ownerGiftNotice,tl):null
  ]);
  return{...coachSub,ownerBroadcast,ownerGiftNotice};
 }
 function notifyQuotaUnlocked(info){
  if(!info?.userId||info.alreadyPaid||info.unlocked===false)return;
  if(info.kind==='adfree'){
   broadcastToUsers([info.userId],{kind:'adfree-unlocked',untilMs:info.untilMs||0,ts:Date.now()});
   push.sendToUsers([info.userId],lang=>({
    title:'✓ '+pushText(lang,'adFreeUnlockedTitle'),
    body:pushText(lang,'adFreeUnlockedBodyFmt').replace('{0}',formatDateForUserLang(info.untilMs,lang)),
    url:'/app/',
    tag:'adfree-'+Date.now()
   })).catch(()=>{});
   return;
  }
  const isGroup=info.kind!=='coach';
  const maxStr=String(info.newMax||'');
  broadcastToUsers([info.userId],{kind:'quota-unlocked',limitKind:info.kind,newMax:info.newMax,ts:Date.now()});
  for(const g of all('SELECT id FROM groups WHERE owner_id=?',info.userId)){
   broadcastToGroup(g.id,{kind:'state',groupId:g.id,ts:Date.now()},info.userId);
  }
  push.sendToUsers([info.userId],lang=>({
   title:'✓ '+pushText(lang,isGroup?'quotaGroupUnlockedTitle':'quotaCoachUnlockedTitle'),
   body:pushText(lang,isGroup?'quotaGroupUnlockedBody':'quotaCoachUnlockedBody').replace('{0}',maxStr),
   url:'/app/',
   tag:'quota-'+info.kind+'-'+Date.now()
  })).catch(()=>{});
 }
 const server=http.createServer(async(req,res)=>{
  res.on('finish',()=>{if(res.statusCode<400&&req.method!=='GET'&&req.method!=='HEAD')void cloudSync.flush()});
  try{
   const proto=req.headers['x-forwarded-proto']==='https'?'https':'http',localOrigin=proto+'://'+req.headers.host,origin=publicOrigin||localOrigin,url=new URL(req.url,origin),route=url.pathname;
   if(req.headers.host&&!/^(localhost|127\.0\.0\.1)(:\d+)?$/.test(req.headers.host)&&req.headers.host!==(publicOrigin?new URL(publicOrigin).host:'')&&host==='127.0.0.1')fail(403,'host_not_allowed');
   res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Robots-Tag','noindex, nofollow, noarchive, nosnippet');res.setHeader('Permissions-Policy','geolocation=()');if(isSecureReq(req))res.setHeader('Strict-Transport-Security','max-age=31536000; includeSubDomains');
   if(route==='/robots.txt'&&(req.method==='GET'||req.method==='HEAD')){
    const rb='User-agent: *\nDisallow: /\n';
    res.writeHead(200,{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'public, max-age=86400','Content-Length':Buffer.byteLength(rb)});
    res.end(req.method==='HEAD'?undefined:rb);
    return;
   }
   if(route==='/api/health'&&req.method==='GET'){
    if(cloudSync.enabled&&url.searchParams.get('ping')==='supabase'){
     const lastHb=Number(get("SELECT value FROM platform_settings WHERE key='last_heartbeat'")?.value||0);
     if(!Number.isFinite(lastHb)||Date.now()-lastHb>6*3600*1000){
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('last_heartbeat',?)",String(Date.now()));
      void cloudSync.flush();
     }
    }
    return response(res,200,{ok:true,scope:publicOrigin?'internet':host==='127.0.0.1'?'this-computer':'network',publicOrigin,supabase:cloudSync.enabled});
   }
   if(route==='/.well-known/assetlinks.json'&&req.method==='GET'){
    const dist=getAppDistributionConfig(db);
    const bodyJson=JSON.stringify([{relation:['delegate_permission/common.handle_all_urls'],target:{namespace:'android_app',package_name:dist.androidPackage,sha256_cert_fingerprints:dist.sha256Fingerprints}}]);
    res.writeHead(200,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'public, max-age=3600','X-Content-Type-Options':'nosniff','Content-Length':Buffer.byteLength(bodyJson)});
    res.end(bodyJson);
    return;
   }
   if((route==='/.well-known/apple-app-site-association'||route==='/apple-app-site-association')&&req.method==='GET'){
    const dist=getAppDistributionConfig(db);
    const appIDs=dist.appleAppId?[dist.appleAppId]:[];
    return response(res,200,{applinks:{apps:[],details:appIDs.map(appID=>({appID,paths:['/?invite=*','/invite/*','/app/*']}))}});
   }
   if(route==='/api/app-distribution'&&req.method==='GET'){
    const dist=getAppDistributionConfig(db);
    const hasApk=Boolean(downloadAPK&&statSync(downloadAPK,{throwIfNoEntry:false})?.isFile());
    return response(res,200,{androidPackage:dist.androidPackage,googlePlayUrl:dist.googlePlayUrl,appleStoreUrl:dist.appleStoreUrl,macStoreUrl:dist.macStoreUrl,directApkUrl:hasApk?'/download/StepTogether.apk':''});
   }
   if(route==='/api/app-version'&&req.method==='GET'){
    const dist=getAppDistributionConfig(db);
    const meta=readApkVersionMeta(downloadAPK);
    const rawPin=Number(get("SELECT value FROM platform_settings WHERE key='owner_pinned_release_code'")?.value||0);
    const ownerPinnedReleaseCode=PREVIOUS_RELEASES_ARCHIVE.some(r=>r.versionCode===rawPin)?rawPin:0;
    return response(res,200,{ok:true,webBuild:WEB_BUILD_VERSION,available:meta.available,versionCode:meta.versionCode,versionName:meta.versionName,packageName:meta.packageName||dist.androidPackage,size:meta.size,updatedAt:meta.updatedAt,apkUrl:meta.available?'/download/StepTogether.apk':'',googlePlayUrl:dist.googlePlayUrl||'',appleStoreUrl:dist.appleStoreUrl||'',macStoreUrl:dist.macStoreUrl||'',previousReleases:PREVIOUS_RELEASES_ARCHIVE,ownerPinnedReleaseCode});
   }
   if(route==='/api/subscription-plan'&&req.method==='GET')return response(res,200,getPublicSubscriptionPlan(db));
   if(route==='/api/legal-info'&&req.method==='GET'){
    const la=getLegalAndAdsConfig(db);
    return response(res,200,{
     ok:true,
     ownerName:la.ownerName,
     email:la.email,
     address:la.address,
     phone:la.phone,
     vatNote:la.vatNote,
     mediaRetentionDays:la.mediaRetentionDays,
     adsEnabled:la.adsEnabled,
     adsMode:la.adsMode,
     adFreeYearFormatted:la.adFreeYearFormatted
    });
   }
   if(route==='/api/app-link'&&req.method==='GET'){const invite=str(url.searchParams.get('invite'),100);if(invite&&!get('SELECT hash FROM invites WHERE hash=? AND revoked=0',digest(invite)))fail(400,'invalid_invite');const dist=getAppDistributionConfig(db);const hasApk=Boolean(downloadAPK&&statSync(downloadAPK,{throwIfNoEntry:false})?.isFile());return response(res,200,{url:homeIdentity.appLink(publicOrigin||origin,invite),schemeUrl:'steptogether://open'+(invite?'?invite='+encodeURIComponent(invite):''),androidPackage:dist.androidPackage,googlePlayUrl:dist.googlePlayUrl,appleStoreUrl:dist.appleStoreUrl,macStoreUrl:dist.macStoreUrl,directApkUrl:hasApk?'/download/StepTogether.apk':''})}
   if(route==='/api/invite-info'&&req.method==='GET'){
    const rawTok=str(url.searchParams.get('token'),100);
    const i=get('SELECT i.group_id,i.role,i.child_id,g.name,g.owner_id FROM invites i JOIN groups g ON i.group_id=g.id WHERE i.hash=? AND i.revoked=0',digest(rawTok));
    if(!i)fail(400,'invalid_invite');
    const isPartner=String(i.child_id||'').startsWith('partner:');
    const linkedRaw=!isPartner&&i.child_id?get("SELECT * FROM memberships WHERE id=? AND role='parent'",i.child_id):null;
    const linked=linkedRaw?resolveRootChildRow(linkedRaw):null;
    let childFirstName='',childLastName='',hasChildPassword=false,childLoginName='';
    if(linked){
     try{const d=JSON.parse(linked.details||'{}');childFirstName=d.firstName||'';childLastName=d.lastName||''}catch{}
     if(!childFirstName&&linked.child){const parts=linked.child.trim().split(/\s+/);childFirstName=parts[0]||'';childLastName=parts.slice(1).join(' ')}
     childLoginName=[childFirstName,childLastName].filter(Boolean).join(' ').trim()||linked.child||'';
     const childUser=get('SELECT id FROM users WHERE email=?',`child-${linked.id}@invite.local`);
     if(childUser){
      try{hasChildPassword=Boolean(JSON.parse(get('SELECT value FROM preferences WHERE user_id=?',childUser.id)?.value||'{}').childPasswordSet)}catch{}
     }
    }
    const viewer=identity(req);
    let authMeta={authenticated:false};
    if(viewer){
     const isOwnAdminGroup=viewer.id===i.owner_id;
     let alreadyInGroup=linked?(viewer.email===`child-${linked.id}@invite.local`):isOwnAdminGroup;
     let existingRole=isOwnAdminGroup?'teacher':'';
     const existingChildren=[];
     const familyChildren=[];
     if(linked){
      if(alreadyInGroup)existingRole='student';
     }else if(isPartner){
      const srcUid=String(i.child_id).slice(8);
      if(viewer.id===srcUid){
       alreadyInGroup=true;existingRole='parent';
      }else{
       const srcRows=all("SELECT id,group_id,child,details FROM memberships WHERE user_id=? AND role='parent'",srcUid);
       if(srcRows.length){
        const allLinked=srcRows.every(sr=>{
         let sd={};try{sd=JSON.parse(sr.details||'{}')}catch{}
         const canon=sd.linkedFrom||sr.id;
         return all("SELECT id,details FROM memberships WHERE user_id=? AND group_id=? AND role='parent'",viewer.id,sr.group_id).some(mr=>{
          let md={};try{md=JSON.parse(mr.details||'{}')}catch{}
          return mr.id===canon||md.linkedFrom===canon;
         });
        });
        if(allLinked){alreadyInGroup=true;existingRole='parent'}
       }
      }
     }else if(!isOwnAdminGroup){
      const myGroupRows=all('SELECT role,child,details FROM memberships WHERE user_id=? AND group_id=?',viewer.id,i.group_id);
      if(myGroupRows.length){
       alreadyInGroup=true;
       existingRole=myGroupRows.some(r=>r.role==='assistant')?'assistant':myGroupRows[0].role;
       for(const r of myGroupRows){
        if(r.role==='parent'){
         let d={};try{d=JSON.parse(r.details||'{}')}catch{}
         const full=[d.firstName,d.lastName].filter(Boolean).join(' ').trim()||String(r.child||'').trim();
         if(full&&!existingChildren.includes(full))existingChildren.push(full);
        }
       }
      }
     }
     if(viewer.base_role==='member'){
      const seenFam=new Set();
      for(const r of all("SELECT child,details FROM memberships WHERE user_id=? AND role='parent'",viewer.id)){
       let d={};try{d=JSON.parse(r.details||'{}')}catch{}
       let fn=String(d.firstName||'').trim(),ln=String(d.lastName||'').trim();
       if(!fn&&r.child){const pts=String(r.child).trim().split(/\s+/);fn=pts[0]||'';ln=pts.slice(1).join(' ')}
       const full=[fn,ln].filter(Boolean).join(' ').trim();
       const key=full.toLowerCase();
       if(fn&&ln&&!seenFam.has(key)){seenFam.add(key);familyChildren.push({firstName:fn,lastName:ln,fullName:full,birthDate:String(d.birthDate||'').trim()})}
      }
     }
     authMeta={
      authenticated:true,
      viewerId:viewer.id,
      viewerName:viewer.name,
      viewerEmail:viewer.email,
      viewerBaseRole:viewer.base_role,
      isOwnAdminGroup,
      requiresMemberAccount:linked?false:(viewer.base_role==='coach'&&!isOwnAdminGroup),
      alreadyInGroup,
      existingRole,
      existingChildren,
      familyChildren
     };
    }
    return response(res,200,{groupId:i.group_id,role:i.role,name:i.name,linkedChild:Boolean(linked),partnerInvite:isPartner,childFirstName,childLastName,childLoginName,hasChildPassword,...authMeta});
   }
   if(route==='/api/webhooks/bank-incoming'&&req.method==='POST'){
    limited(req,'bank_webhook',60);
    const expectedSecret=getQuotaConfig(db).ibanWebhookSecret;
    if(!expectedSecret||expectedSecret.length<12)fail(503,'webhook_not_configured');
    const authHdr=String(req.headers.authorization||'');
    const bearer=authHdr.toLowerCase().startsWith('bearer ')?authHdr.slice(7).trim():'';
    const candidate=bearer||str(req.headers['x-webhook-secret'],200)||str(url.searchParams.get('secret'),200);
    if(!timingSafeEqual(createHash('sha256').update(candidate).digest(),createHash('sha256').update(expectedSecret).digest()))fail(401,'unauthorized');
    const payload=await body(req,262144);
    const unlocked=processIncomingBankTransactions(db,payload);
    for(const item of unlocked)notifyQuotaUnlocked(item);
    if(unlocked.length)await cloudSync.flush();
    return response(res,200,{ok:true,unlockedCount:unlocked.length,unlockedCodes:unlocked.map(u=>u.order.code)});
   }
   if(route==='/api/webhooks/google-play'&&req.method==='POST'){
    limited(req,'store_webhook',120);
    const sbCfg=getStoreBillingConfig(db);
    const expectedSecret=sbCfg.googleWebhookSecret;
    if(!expectedSecret||expectedSecret.length<12)fail(503,'webhook_not_configured');
    const authHdr=String(req.headers.authorization||'');
    const bearer=authHdr.toLowerCase().startsWith('bearer ')?authHdr.slice(7).trim():'';
    const candidate=bearer||str(req.headers['x-webhook-secret'],200)||str(url.searchParams.get('secret'),200);
    if(!timingSafeEqual(createHash('sha256').update(candidate).digest(),createHash('sha256').update(expectedSecret).digest()))fail(401,'unauthorized');
    const payload=await body(req,262144);
    const out=await handleGoogleRtdnWebhook(db,payload,{decryptFn:decryptStoredText});
    if(out?.userId){
     if(out.applied?.kind==='adfree')notifyQuotaUnlocked({userId:out.userId,kind:'adfree',untilMs:out.applied.untilMs});
     else if(out.applied?.kind==='admin_sub'&&out.applied.addedSlots>0)notifyQuotaUnlocked({userId:out.userId,kind:'group',newMax:out.applied.quota?.maxGroups});
     broadcastToUsers([out.userId],{kind:'state',ts:Date.now()});
     await cloudSync.flush();
    }
    return response(res,200,out);
   }
   if(route==='/api/webhooks/apple-iap'&&req.method==='POST'){
    limited(req,'store_webhook',120);
    const sbCfg=getStoreBillingConfig(db);
    const expectedSecret=sbCfg.appleWebhookSecret;
    if(!expectedSecret||expectedSecret.length<12)fail(503,'webhook_not_configured');
    const authHdr=String(req.headers.authorization||'');
    const bearer=authHdr.toLowerCase().startsWith('bearer ')?authHdr.slice(7).trim():'';
    const candidate=bearer||str(req.headers['x-webhook-secret'],200)||str(url.searchParams.get('secret'),200);
    if(!timingSafeEqual(createHash('sha256').update(candidate).digest(),createHash('sha256').update(expectedSecret).digest()))fail(401,'unauthorized');
    const payload=await body(req,262144);
    const out=await handleAppleServerNotificationV2(db,payload,{decryptFn:decryptStoredText});
    if(out?.userId){
     if(out.applied?.kind==='adfree')notifyQuotaUnlocked({userId:out.userId,kind:'adfree',untilMs:out.applied.untilMs});
     else if(out.applied?.kind==='admin_sub'&&out.applied.addedSlots>0)notifyQuotaUnlocked({userId:out.userId,kind:'group',newMax:out.applied.quota?.maxGroups});
     broadcastToUsers([out.userId],{kind:'state',ts:Date.now()});
     await cloudSync.flush();
    }
    return response(res,200,out);
   }
   if(!['GET','HEAD'].includes(req.method)){
    if(req.headers.origin&&req.headers.origin!==origin&&req.headers.origin!==localOrigin)fail(403,'origin_not_allowed');
    if(req.headers['x-our-stage']!=='1')fail(403,'request_not_allowed');
    limited(req,'api',450);
   }
   if(route==='/api/install-event'&&req.method==='POST'){limited(req,'install',15);recordDownload(db,'pwa',req.headers['user-agent']||'');return response(res,200,{ok:true})}
   if(route.startsWith('/api/owner/')){
    if(!ownerSecret||ownerSecret.length<8)fail(503,'owner_not_configured');
    if(route==='/api/owner/auth-info'&&req.method==='GET'){
     limited(req,'owner_status',30);
     const pk=webauthn.ownerStatus(req,publicOrigin);
     const hasCustomPassword=Boolean(get("SELECT value FROM platform_settings WHERE key='owner_pw_hash'")?.value);
     return response(res,200,{ok:true,emailHint:maskOwnerEmail(getOwnerRecoveryEmail()),hasCustomPassword,passkeySupported:pk.supported,hasPasskey:pk.count>0,mailConfigured:isMailSystemConfigured()});
    }
    if(route==='/api/owner/login'&&req.method==='POST'){
     limited(req,'owner_auth',12);checkAuthFailureLock('owner_pw',8);
     const b=await body(req),cand=typeof b.secret==='string'?b.secret.trim():'';
     const rawEmail=typeof b.email==='string'?b.email.trim().toLowerCase():'';
     const pwOk=await verifyOwnerSecretCandidate(cand);
     const emailOk=!rawEmail||rawEmail===getOwnerRecoveryEmail();
     if(!pwOk||!emailOk){recordAuthFailure('owner_pw',8,900000);fail(401,'wrong_secret')}
     clearAuthFailures('owner_pw');
     return response(res,200,{ok:true},issueOwnerCookieHeader(req));
    }
    if(route==='/api/owner/bio/login'&&req.method==='POST'){
     limited(req,'owner_auth',15);const b=await body(req),raw=str(b.bioToken,220);
     if(raw.length<20)fail(401,'biometrics_not_enrolled');
     const candBuf=Buffer.from(digest(raw),'hex');
     const list=readOwnerBioTokens();
     let matched=false;
     for(const it of list){
      const hBuf=Buffer.from(String(it.hash||''),'hex');
      if(hBuf.length===candBuf.length&&timingSafeEqual(hBuf,candBuf))matched=true;
     }
     if(!matched)fail(401,'biometrics_not_enrolled');
     return response(res,200,{ok:true},issueOwnerCookieHeader(req));
    }
    if(route==='/api/owner/webauthn/login/options'&&req.method==='POST'){
     limited(req,'owner_auth',20);
     return response(res,200,webauthn.ownerLoginOptions(req,publicOrigin));
    }
    if(route==='/api/owner/webauthn/login/verify'&&req.method==='POST'){
     limited(req,'owner_auth',20);
     webauthn.ownerLoginVerify(req,publicOrigin,await body(req));
     await cloudSync.flush();
     return response(res,200,{ok:true},issueOwnerCookieHeader(req));
    }
    if(route==='/api/owner/password-reset/request'&&req.method==='POST'){
     limited(req,'owner_pw_reset',6);const b=await body(req);
     const typedEmail=str(b.email,254).toLowerCase();
     const targetEmail=getOwnerRecoveryEmail();
     if(typedEmail&&typedEmail!==targetEmail)fail(400,'wrong_owner_email');
     if(!isMailSystemConfigured())fail(503,'mail_not_configured');
     const nowMs=mailClock();
     let prevState=null;
     try{
      const encPrev=get("SELECT value FROM platform_settings WHERE key='owner_reset_state_enc'")?.value||'';
      if(encPrev)prevState=JSON.parse(decryptStoredText(db,encPrev)||'null');
     }catch{}
     if(prevState&&prevState.expires>nowMs&&prevState.sentAt&&(nowMs-prevState.sentAt)<Math.min(60000,Math.max(0,safeMailCooldownMs))){
      return response(res,200,{ok:true,recentlySent:true,emailHint:maskOwnerEmail(targetEmail),expiresMinutes:30});
     }
     const rawToken=token();
     const nextState={hash:digest(rawToken),expires:nowMs+1800000,sentAt:nowMs};
     run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_reset_state_enc',?)",encryptStoredText(db,JSON.stringify(nextState)));
     const resetUrl=(publicOrigin||origin)+'/owner?reset='+rawToken;
     const subject='Пульт Владельца StepTogether — Восстановление пароля';
     const text=`Здравствуйте, Сергей!\n\nВы запросили смену пароля от защищённого Пульта Владельца StepTogether.\n\nОдноразовая ссылка для установки нового пароля (действует 30 минут):\n${resetUrl}\n\nЕсли это были не вы, просто проигнорируйте это письмо — доступ останется полностью защищён.`;
     const deliver=getMailDeliver();
     try{
      await deliver({to:targetEmail,subject,text});
     }catch(err){
      fail(502,'mail_delivery_failed',{detail:String(err?.brevoDetail||err?.message||'').slice(0,240)});
     }
     const qState=readMailQuotaState(db,{decryptText:raw=>decryptStoredText(db,raw),nowMs});
     qState.sentToday+=1;
     writeMailQuotaState(db,qState,{encryptText:raw=>encryptStoredText(db,raw)});
     await cloudSync.flush();
     return response(res,200,{ok:true,emailHint:maskOwnerEmail(targetEmail),expiresMinutes:30});
    }
    if(route==='/api/owner/password-reset/confirm'&&req.method==='POST'){
     limited(req,'owner_pw_confirm',8);const b=await body(req);
     const rawToken=str(b.token,200);
     const newPw=typeof b.newPassword==='string'?b.newPassword.trim():'';
     if(!rawToken)fail(400,'invalid_token');
     if(newPw.length<6||newPw.length>128)fail(400,'invalid_password');
     const nowMs=mailClock();
     let stReset=null;
     try{
      const enc=get("SELECT value FROM platform_settings WHERE key='owner_reset_state_enc'")?.value||'';
      if(enc)stReset=JSON.parse(decryptStoredText(db,enc)||'null');
     }catch{}
     if(!stReset||!stReset.hash||!(Number(stReset.expires)>nowMs))fail(400,'reset_expired');
     const candBuf=Buffer.from(digest(rawToken),'hex'),expBuf=Buffer.from(String(stReset.hash),'hex');
     if(candBuf.length!==expBuf.length||!timingSafeEqual(candBuf,expBuf))fail(400,'invalid_token');
     const salt=randomBytes(16).toString('hex'),hash=await hashPassword(newPw,salt);
     const nextVer=String((Number(getOwnerPwVer())||0)+1);
     run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_pw_salt',?)",salt);
     run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_pw_hash',?)",hash);
     run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_pw_ver',?)",nextVer);
     run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_reset_state_enc','')");
     clearAuthFailures('owner_pw');
     await cloudSync.flush();
     return response(res,200,{ok:true},issueOwnerCookieHeader(req));
    }
    if(route==='/api/owner/logout'&&req.method==='POST')return response(res,200,{ok:true},{'Set-Cookie':'st_owner=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'});
    if(!verifyOwnerCookie(req))fail(401,'owner_sign_in');
    const ownerApkCandidate=ownerDownloadAPK||path.join(base,'StepTogether_Owner.apk');
    const ownerMacCandidate=ownerMacZip||path.join(base,'StepTogether_Owner_Mac.zip');
    const getOwnerSecuritySummary=()=>{
     const pk=webauthn.ownerStatus(req,publicOrigin);
     const bioList=readOwnerBioTokens();
     const autoLockRaw=Number(get("SELECT value FROM platform_settings WHERE key='owner_auto_lock_min'")?.value??15);
     const autoLockMinutes=Number.isFinite(autoLockRaw)&&autoLockRaw>=0?Math.min(240,Math.floor(autoLockRaw)):15;
     const ownerApkMeta=readApkVersionMeta(ownerApkCandidate);
     const macSt=statSync(ownerMacCandidate,{throwIfNoEntry:false});
     return{
      recoveryEmail:getOwnerRecoveryEmail(),
      hasCustomPassword:Boolean(get("SELECT value FROM platform_settings WHERE key='owner_pw_hash'")?.value),
      autoLockMinutes,
      bioCount:bioList.length,
      passkey:pk,
      ownerApk:{available:ownerApkMeta.available,packageName:ownerApkMeta.packageName||'com.steptogether.owner',versionName:ownerApkMeta.versionName||'1.0.1',size:ownerApkMeta.size||0},
      ownerMac:{available:Boolean(macSt?.isFile()),size:macSt?.size||0}
     };
    };
    const getOwnerMailSummary=()=>{
     const cfg=getCloudMailConfig(db,{decryptText:raw=>decryptStoredText(db,raw)});
     const nowMs=mailClock(),today=utcDayKey(nowMs);
     const qState=readMailQuotaState(db,{decryptText:raw=>decryptStoredText(db,raw),nowMs});
     const quotaReached=qState.quotaHitDay===today||qState.sentToday>=safeMailDailyLimit;
     const nextResetAt=nextUtcMidnightMs(nowMs);
     return{
      configured:cfg.configured,
      senderEmail:cfg.senderEmail||'',
      maskedKey:cfg.maskedKey||'',
      dailyLimit:safeMailDailyLimit,
      sentToday:qState.sentToday,
      remainingToday:quotaReached?0:Math.max(0,safeMailDailyLimit-qState.sentToday),
      quotaReached,
      queueLength:qState.queue.length,
      nextResetAt,
      resetInMinutes:Math.max(1,Math.ceil((nextResetAt-nowMs)/60000)),
      queuePreview:qState.queue.slice(0,20).map((it,idx)=>{
       const eta=computeActiveQueueEta(idx,qState,nowMs,safeMailDailyLimit);
       return{position:eta.queuePosition,email:it.email,name:it.name||'',lang:it.lang||'ru',queuedAt:it.queuedAt||nowMs,waitMinutes:eta.waitMinutes,waitSeconds:eta.waitSeconds,estimatedAt:eta.estimatedAt};
      })
     };
    };
    const describeUserRole=(uRow)=>{
     if(uRow.base_role==='coach')return 'Администратор';
     const roles=new Set(all('SELECT role FROM memberships WHERE user_id=?',uRow.id).map(r=>r.role));
     if(roles.has('assistant'))return 'Coach';
     if(roles.has('parent'))return 'Родитель';
     if(roles.has('student'))return 'Участник';
     return 'Пользователь';
    };
    const getReleaseChannelSummary=()=>{
     const meta=readApkVersionMeta(downloadAPK);
     const rawPin=Number(get("SELECT value FROM platform_settings WHERE key='owner_pinned_release_code'")?.value||0);
     const pinnedCode=PREVIOUS_RELEASES_ARCHIVE.some(r=>r.versionCode===rawPin)?rawPin:0;
     return{currentVersionCode:meta.versionCode||45,currentVersionName:meta.versionName||'1.2.4',pinnedCode,previousReleases:PREVIOUS_RELEASES_ARCHIVE};
    };
    const getOwnerPanelReleaseSummary=()=>{
     const ownerApkMeta=readApkVersionMeta(ownerApkCandidate);
     const rawPin=Number(get("SELECT value FROM platform_settings WHERE key='owner_panel_pinned_code'")?.value||0);
     const pinnedOwnerCode=OWNER_PANEL_PREVIOUS_RELEASES.some(r=>r.versionCode===rawPin)?rawPin:0;
     return{
      currentVersionCode:OWNER_PANEL_CURRENT_RELEASE.versionCode,
      currentVersionName:OWNER_PANEL_CURRENT_RELEASE.versionName,
      currentDate:OWNER_PANEL_CURRENT_RELEASE.date,
      pinnedOwnerCode,
      previousReleases:OWNER_PANEL_PREVIOUS_RELEASES,
      ownerApkAvailable:ownerApkMeta.available,
      ownerApkPackageName:ownerApkMeta.packageName||'com.steptogether.owner',
      ownerApkVersionCode:ownerApkMeta.versionCode||2,
      ownerApkVersionName:ownerApkMeta.versionName||'1.0.1',
      ownerApkSize:ownerApkMeta.size||0
     };
    };
    const getSystemHealthSummary=(sbCfg,mailSummary)=>{
     let dbAlive=false;
     try{dbAlive=Number(get('SELECT 1 AS ok')?.ok||0)===1}catch{}
     const sbHealth=typeof cloudSync.getHealth==='function'?cloudSync.getHealth():{ok:true,enabled:Boolean(cloudSync.enabled),pendingCount:0,lastError:''};
     const brevoOk=mailSummary.configured?!mailSummary.quotaReached:true;
     const gpWebhookReady=Boolean(sbCfg?.googleWebhookSecret&&sbCfg.googleWebhookSecret.length>=12);
     const apWebhookReady=Boolean(sbCfg?.appleWebhookSecret&&sbCfg.appleWebhookSecret.length>=12);
     return{
      render:{
       ok:dbAlive,
       statusText:dbAlive?'ОК':'Сбой БД',
       uptimeSec:Math.floor(process.uptime()),
       rssMb:Math.round((process.memoryUsage?.().rss||0)/1048576)
      },
      supabase:{
       ok:Boolean(sbHealth.ok),
       enabled:Boolean(sbHealth.enabled),
       pendingCount:Number(sbHealth.pendingCount||0),
       statusText:sbHealth.ok?'ОК':'Повтор синхр.',
       detail:sbHealth.enabled?'Франкфурт PostgreSQL подключён':'Локальная база активна'
      },
      brevo:{
       ok:brevoOk,
       configured:Boolean(mailSummary.configured),
       sentToday:Number(mailSummary.sentToday||0),
       dailyLimit:Number(mailSummary.dailyLimit||300),
       statusText:mailSummary.quotaReached?'Лимит 300/300':'ОК'
      },
      googlePlay:{
       ok:gpWebhookReady,
       keyLoaded:Boolean(sbCfg?.googleReady),
       enabled:Boolean(sbCfg?.enabled),
       statusText:gpWebhookReady?'ОК':'Проверь вебхук',
       detail:sbCfg?.googleReady?'Ключ проверки и RTDN вебхук активны':'Модуль Google Play Billing и вебхук готовы'
      },
      appleStore:{
       ok:apWebhookReady,
       keyLoaded:Boolean(sbCfg?.hasApplePrivateKey),
       rootCaReady:true,
       enabled:Boolean(sbCfg?.enabled),
       statusText:apWebhookReady?'ОК':'Проверь вебхук',
       detail:'StoreKit 2 Root CA G3 и ASN V2 вебхук активны'
      }
     };
    };
    if(route==='/api/owner/dashboard'&&req.method==='GET'){
     const sbCfg=getStoreBillingConfig(db,{decryptFn:decryptStoredText});
     const mailSummary=getOwnerMailSummary();
     return response(res,200,{...getOwnerDashboardData(db),storeBilling:sbCfg,profanityFilter:getProfanityFilterConfig(db),mail:mailSummary,ownerSecurity:getOwnerSecuritySummary(),releaseChannel:getReleaseChannelSummary(),ownerPanelRelease:getOwnerPanelReleaseSummary(),fcmPush:push.getFcmSummary(),systemHealth:getSystemHealthSummary(sbCfg,mailSummary)});
    }
    if(route==='/api/owner/fcm-config'&&req.method==='POST'){
     const b=await body(req,65536);
     if(b?.clear===true){
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('fcm_service_account_enc','')");
      await cloudSync.flush();
      return response(res,200,{ok:true,fcmPush:push.getFcmSummary()});
     }
     let parsed=null;
     if(typeof b?.serviceAccountJson==='string'&&b.serviceAccountJson.trim()){
      try{parsed=JSON.parse(b.serviceAccountJson.trim())}catch{fail(400,'invalid_fcm_service_account_json')}
     }else if(b?.serviceAccountJson&&typeof b.serviceAccountJson==='object'){
      parsed=b.serviceAccountJson;
     }else{
      fail(400,'invalid_fcm_service_account_json');
     }
     if(!parsed||parsed.type!=='service_account'||typeof parsed.project_id!=='string'||!parsed.project_id.trim()||typeof parsed.client_email!=='string'||!parsed.client_email.trim()||typeof parsed.private_key!=='string'||!parsed.private_key.includes('PRIVATE KEY')){
      fail(400,'invalid_fcm_service_account_json');
     }
     try{createPrivateKey(parsed.private_key)}catch{fail(400,'invalid_fcm_private_key')}
     run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('fcm_service_account_enc',?)",encryptStoredText(db,JSON.stringify(parsed)));
     await cloudSync.flush();
     return response(res,200,{ok:true,fcmPush:push.getFcmSummary()});
    }
    if(route==='/api/owner/panel-version'&&req.method==='GET'){
     return response(res,200,{ok:true,ownerPanelRelease:getOwnerPanelReleaseSummary()});
    }
    if(route==='/api/owner/owner-release-channel'&&req.method==='POST'){
     const b=await body(req);
     const reqCode=Number(b?.pinnedOwnerCode||0);
     const cleanCode=OWNER_PANEL_PREVIOUS_RELEASES.some(r=>r.versionCode===reqCode)?reqCode:0;
     run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_panel_pinned_code',?)",String(cleanCode));
     await cloudSync.flush();
     return response(res,200,{ok:true,ownerPanelRelease:getOwnerPanelReleaseSummary()});
    }
    if(route==='/api/owner/admin-broadcast'&&req.method==='POST'){
     const b=await body(req,16384);
     const savedBc=saveOwnerAdminBroadcast(db,{title:str(b?.title,140),text:str(b?.text,600),active:b?.active!==false});
     await cloudSync.flush();
     const adminUids=all("SELECT id FROM users WHERE base_role='coach'").map(r=>r.id);
     if(adminUids.length){
      const locByLang=new Map();
      const getLocBc=async(rawL)=>{
       const tl=normalizeAppLang(rawL,'ru');
       if(!locByLang.has(tl))locByLang.set(tl,await localizeOwnerBroadcastForLang(savedBc,tl));
       return locByLang.get(tl);
      };
      if(sseClients.size){
       const adminSet=new Set(adminUids);
       for(const c of sseClients){
        if(!adminSet.has(c.userId))continue;
        const cl=c.lang||getUserAppLang(c.userId)||'ru';
        const locBc=await getLocBc(cl);
        const frame=`event: sync\ndata: ${JSON.stringify({kind:'owner-broadcast',broadcast:locBc,ts:Date.now()})}\n${SSE_PAD}\n\n`;
        try{c.res.write(frame)}catch{sseClients.delete(c)}
       }
      }
      if(savedBc.active){
       const uidsByLang=new Map();
       for(const uid of adminUids){
        const ul=normalizeAppLang(getUserAppLang(uid),'ru');
        if(!uidsByLang.has(ul))uidsByLang.set(ul,[]);
        uidsByLang.get(ul).push(uid);
       }
       for(const [ul,uids] of uidsByLang.entries()){
        const locBc=await getLocBc(ul);
        await push.sendToUsers(uids,lang=>{
         const effL=normalizeAppLang(lang,ul);
         return{
          title:'★ '+(locBc.title||pushText(effL,'ownerBroadcastTitle')),
          body:locBc.text||pushText(effL,'ownerBroadcastTitle'),
          url:'/app/',
          tag:'obc-'+(savedBc.id||Date.now())
         };
        }).catch(()=>{});
       }
      }
     }
     return response(res,200,{ok:true,ownerBroadcast:savedBc});
    }
    if(route==='/api/owner/gift-month'&&req.method==='POST'){
     const b=await body(req,16384);
     const mode=str(b?.mode,30)||'single';
     const userId=str(b?.userId,100);
     const note=str(b?.note,400);
     const days=Math.max(1,Math.min(365,Math.trunc(Number(b?.days||30))));
     const giftRes=giftAdminFreeMonth(db,{mode,userId,days,note});
     let googleDeferredCount=0;
     for(const r of giftRes.recipients){
      if(r.storePlatform==='google'&&r.purchaseToken&&r.storeProductId){
       const def=await deferGooglePlaySubscriptionDays(db,{
        productId:r.storeProductId,
        purchaseToken:r.purchaseToken,
        currentExpiryMs:r.prevStoreExpiryMs||r.prevExpiresAt,
        addDays:days
       },{decryptFn:decryptStoredText});
       if(def.deferredInGoogle)googleDeferredCount+=1;
       r.googleDeferred=Boolean(def.deferredInGoogle);
      }
     }
     await cloudSync.flush();
     const noteByLang=new Map();
     for(const r of giftRes.recipients){
      const recLang=normalizeAppLang(getUserAppLang(r.userId),'ru');
      let locGift=await localizeOwnerGiftNoticeForLang(r.giftNotice,recLang);
      if(note&&!noteByLang.has(recLang))noteByLang.set(recLang,locGift.note||'');
      if(sseClients.size){
       for(const c of sseClients){
        if(c.userId!==r.userId)continue;
        const cl=normalizeAppLang(c.lang||recLang,'ru');
        const cGift=cl===recLang?locGift:(await localizeOwnerGiftNoticeForLang(r.giftNotice,cl));
        const frame=`event: sync\ndata: ${JSON.stringify({kind:'owner-gift',giftNotice:cGift,expiresAt:r.newExpiresAt,ts:Date.now()})}\n${SSE_PAD}\n\n`;
        try{c.res.write(frame)}catch{sseClients.delete(c)}
       }
      }
      await push.sendToUsers([r.userId],lang=>{
       const effL=normalizeAppLang(lang,recLang);
       const dStr=formatDateForUserLang(r.newExpiresAt,effL);
       const pTitle='🎁 '+pushText(effL,'ownerGiftTitle');
       const baseBody=pushText(effL,'ownerGiftBodyFmt').replace('{0}',dStr);
       const notePart=(effL===recLang?locGift?.note:noteByLang.get(effL))||'';
       return{
        title:pTitle,
        body:notePart?`${baseBody} — ${notePart}`:baseBody,
        url:'/app/',
        tag:'gift-'+(r.giftNotice?.id||Date.now())
       };
      }).catch(()=>{});
     }
     return response(res,200,{...giftRes,googleDeferredCount});
    }
    if(route==='/api/owner/apps'&&req.method==='POST'){
     const b=await body(req,16384);
     const act=str(b?.action,30)||'save';
     if(act==='reorder'){
      const dev=b?.device==='mobile'?'mobile':'desktop';
      const ownerApps=saveOwnerAppsOrder(db,{device:dev,appOrder:Array.isArray(b?.appOrder)?b.appOrder:[]});
      await cloudSync.flush();
      return response(res,200,{ok:true,device:dev,ownerApps});
     }
     if(act==='delete'){
      const ownerApps=deleteOwnerAppEntry(db,str(b?.id,64));
      await cloudSync.flush();
      return response(res,200,{ok:true,ownerApps});
     }
     const {savedId,registry}=saveOwnerAppEntry(db,{
      id:str(b?.id,64),
      name:str(b?.name,80),
      subtitle:str(b?.subtitle,160),
      panelUrl:str(b?.panelUrl,400),
      appUrl:str(b?.appUrl,400),
      iconUrl:str(b?.iconUrl,400),
      accentColor:str(b?.accentColor,20)
     });
     await cloudSync.flush();
     return response(res,200,{ok:true,savedId,ownerApps:registry});
    }
    if(route==='/api/owner/release-channel'&&req.method==='POST'){
     const b=await body(req);
     const reqCode=Number(b?.pinnedCode||0);
     const cleanCode=PREVIOUS_RELEASES_ARCHIVE.some(r=>r.versionCode===reqCode)?reqCode:0;
     run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_pinned_release_code',?)",String(cleanCode));
     await cloudSync.flush();
     return response(res,200,{ok:true,releaseChannel:getReleaseChannelSummary()});
    }
    if(route==='/api/owner/layout'&&req.method==='POST'){
     const b=await body(req);
     const dev=b?.device==='mobile'?'mobile':'desktop';
     const statOrder=normalizeOwnerOrder(b?.statOrder,DEFAULT_OWNER_STAT_ORDER);
     const tileOrder=normalizeOwnerOrder(b?.tileOrder,DEFAULT_OWNER_TILE_ORDER);
     if(dev==='mobile'){
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_mobile_stat_order',?)",JSON.stringify(statOrder));
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_mobile_tile_order',?)",JSON.stringify(tileOrder));
     }else{
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_stat_order',?)",JSON.stringify(statOrder));
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_tile_order',?)",JSON.stringify(tileOrder));
     }
     await cloudSync.flush();
     const curOwnerLayout=getOwnerDashboardData(db).ownerLayout;
     return response(res,200,{ok:true,device:dev,ownerLayout:curOwnerLayout});
    }
    if(route==='/api/owner/security'&&req.method==='POST'){
     const b=await body(req);
     let extraHeaders={};
     if(b.recoveryEmail!==undefined){
      const nextEmail=str(b.recoveryEmail,254).toLowerCase();
      if(!nextEmail||!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(nextEmail))fail(400,'invalid_email');
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_recovery_email',?)",nextEmail);
     }
     if(b.autoLockMinutes!==undefined){
      const mins=Math.max(0,Math.min(240,Math.floor(Number(b.autoLockMinutes)||0)));
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_auto_lock_min',?)",String(mins));
     }
     if(typeof b.newPassword==='string'&&b.newPassword.trim()!==''){
      const curCand=typeof b.currentPassword==='string'?b.currentPassword.trim():'';
      if(!(await verifyOwnerSecretCandidate(curCand)))fail(401,'wrong_current_password');
      const newPw=b.newPassword.trim();
      if(newPw.length<6||newPw.length>128)fail(400,'invalid_password');
      const salt=randomBytes(16).toString('hex'),hash=await hashPassword(newPw,salt);
      const nextVer=String((Number(getOwnerPwVer())||0)+1);
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_pw_salt',?)",salt);
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_pw_hash',?)",hash);
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_pw_ver',?)",nextVer);
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_reset_state_enc','')");
      extraHeaders=issueOwnerCookieHeader(req);
     }
     await cloudSync.flush();
     return response(res,200,{ok:true,ownerSecurity:getOwnerSecuritySummary()},extraHeaders);
    }
    if(route==='/api/owner/bio/enroll'&&req.method==='POST'){
     const b=await body(req);
     const rawBioToken=randomBytes(36).toString('base64url');
     const label=str(b.label,80)||'Android Пульт Владельца';
     const next=[{hash:digest(rawBioToken),label,createdAt:Date.now()},...readOwnerBioTokens()].slice(0,5);
     writeOwnerBioTokens(next);
     await cloudSync.flush();
     return response(res,200,{ok:true,bioToken:rawBioToken,bioCount:next.length});
    }
    if(route==='/api/owner/bio/tokens'&&req.method==='DELETE'){
     writeOwnerBioTokens([]);
     await cloudSync.flush();
     return response(res,200,{ok:true,bioCount:0});
    }
    if(route==='/api/owner/webauthn/register/options'&&req.method==='POST'){
     return response(res,200,webauthn.ownerRegisterOptions(req,publicOrigin,getOwnerRecoveryEmail()));
    }
    if(route==='/api/owner/webauthn/register/verify'&&req.method==='POST'){
     const resW=webauthn.ownerRegisterVerify(req,publicOrigin,await body(req));
     await cloudSync.flush();
     return response(res,200,{...resW,ownerSecurity:getOwnerSecuritySummary()});
    }
    if(route==='/api/owner/webauthn/credentials'&&req.method==='DELETE'){
     const credId=str(url.searchParams.get('id'),512);
     const resW=webauthn.ownerRemoveCredentials(req,publicOrigin,credId);
     await cloudSync.flush();
     return response(res,200,{...resW,ownerSecurity:getOwnerSecuritySummary()});
    }
    if(route==='/api/owner/download-apk'&&(req.method==='GET'||req.method==='HEAD')){
     const stApk=statSync(ownerApkCandidate,{throwIfNoEntry:false});
     if(!stApk?.isFile())fail(404,'owner_apk_not_built');
     res.writeHead(200,{'Content-Type':'application/vnd.android.package-archive','Content-Disposition':'attachment; filename="StepTogether_Owner.apk"','Content-Length':stApk.size,'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'});
     if(req.method==='HEAD'){res.end();return}
     const dl=createReadStream(ownerApkCandidate);
     dl.on('error',()=>res.destroy());
     res.on('close',()=>dl.destroy());
     dl.pipe(res);
     return;
    }
    if(route==='/api/owner/download-mac'&&(req.method==='GET'||req.method==='HEAD')){
     const stMac=statSync(ownerMacCandidate,{throwIfNoEntry:false});
     if(!stMac?.isFile())fail(404,'owner_mac_not_built');
     res.writeHead(200,{'Content-Type':'application/zip','Content-Disposition':'attachment; filename="StepTogether_Owner_Mac.zip"','Content-Length':stMac.size,'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'});
     if(req.method==='HEAD'){res.end();return}
     const dl=createReadStream(ownerMacCandidate);
     dl.on('error',()=>res.destroy());
     res.on('close',()=>dl.destroy());
     dl.pipe(res);
     return;
    }
    if(route==='/api/owner/mail-settings'&&req.method==='POST'){
     const b=await body(req);
     if(b.clear===true){
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('mail_sender_email','')");
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('mail_brevo_api_key_enc','')");
      await cloudSync.flush();
      return response(res,200,{ok:true,mail:getOwnerMailSummary()});
     }
     const senderEmail=str(b.senderEmail,254).toLowerCase();
     const rawApiKey=typeof b.brevoApiKey==='string'?b.brevoApiKey.trim().slice(0,300):'';
     if(!senderEmail||!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(senderEmail))fail(400,'invalid_email');
     const prevCfg=getCloudMailConfig(db,{decryptText:raw=>decryptStoredText(db,raw)});
     if(!rawApiKey&&!prevCfg.apiKey)fail(400,'missing_api_key');
     run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('mail_sender_email',?)",senderEmail);
     if(rawApiKey){
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('mail_brevo_api_key_enc',?)",encryptStoredText(db,rawApiKey));
     }
     await cloudSync.flush();
     return response(res,200,{ok:true,mail:getOwnerMailSummary()});
    }
    if(route==='/api/owner/mail-test'&&req.method==='POST'){
     const b=await body(req);
     const cfg=getCloudMailConfig(db,{decryptText:raw=>decryptStoredText(db,raw)});
     if(!cfg.configured&&!mailSender)fail(503,'mail_not_configured');
     const toEmail=str(b.toEmail,254).toLowerCase()||cfg.senderEmail;
     if(!toEmail||!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(toEmail))fail(400,'invalid_email');
     const sampleUrl=(publicOrigin||origin)+'/';
     const subject='StepTogether — Проверка автоматической почты ✓';
     const text=`Поздравляем! Автоматическая отправка писем StepTogether успешно настроена и работает.\n\nАдрес приложения: ${sampleUrl}\nОтправитель: StepTogether <${cfg.senderEmail||toEmail}>\n\nТеперь все пользователи могут самостоятельно восстанавливать забытый пароль по кнопке «Забыли пароль?» на экране входа.`;
     const deliver=getMailDeliver();
     try{
      await deliver({to:toEmail,subject,text});
     }catch(err){
      if(isBrevoQuotaError(err)){
       const nowMs=mailClock();
       const qState=readMailQuotaState(db,{decryptText:raw=>decryptStoredText(db,raw),nowMs});
       qState.quotaHitDay=utcDayKey(nowMs);
       writeMailQuotaState(db,qState,{encryptText:raw=>encryptStoredText(db,raw)});
       await cloudSync.flush();
      }
      fail(502,'mail_delivery_failed',{detail:String(err?.brevoDetail||err?.message||'').slice(0,240)});
     }
     const nowMs=mailClock();
     const qState=readMailQuotaState(db,{decryptText:raw=>decryptStoredText(db,raw),nowMs});
     qState.sentToday+=1;
     writeMailQuotaState(db,qState,{encryptText:raw=>encryptStoredText(db,raw)});
     await cloudSync.flush();
     return response(res,200,{ok:true,sentTo:toEmail,mail:getOwnerMailSummary()});
    }
    if(route==='/api/owner/users'&&req.method==='GET'){
     const q=str(url.searchParams.get('q'),120).toLowerCase();
     const allAdultUsers=all("SELECT id,email,name,base_role,created_at FROM users WHERE lower(email) NOT LIKE '%@invite.local' ORDER BY created_at DESC,name ASC");
     const matched=(q?allAdultUsers.filter(u=>u.email.toLowerCase().includes(q)||u.name.toLowerCase().includes(q)):allAdultUsers).slice(0,25);
     return response(res,200,{users:matched.map(u=>({id:u.id,email:u.email,name:u.name,roleLabel:describeUserRole(u),createdAt:u.created_at||0}))});
    }
    if(route==='/api/owner/password-reset'&&req.method==='POST'){
     const b=await body(req);
     const uid=str(b.userId,120),em=str(b.email,254).toLowerCase();
     const target=uid?get('SELECT id,email,name,base_role FROM users WHERE id=?',uid):(em?get('SELECT id,email,name,base_role FROM users WHERE lower(email)=?',em):null);
     if(!target||String(target.email||'').toLowerCase().endsWith('@invite.local'))fail(404,'not_found');
     const directPw=typeof b.newPassword==='string'?b.newPassword:'';
     if(directPw){
      if(directPw.length<4||directPw.length>128)fail(400,'invalid_password');
      const salt=randomBytes(16).toString('hex'),hash=await hashPassword(directPw,salt);
      run('UPDATE users SET salt=?,password_hash=? WHERE id=?',salt,hash,target.id);
      run('DELETE FROM password_resets WHERE user_id=?',target.id);
      run('DELETE FROM sessions WHERE user_id=?',target.id);
      await cloudSync.flush();
      return response(res,200,{ok:true,mode:'direct',user:{id:target.id,name:target.name,email:target.email,roleLabel:describeUserRole(target)}});
     }
     const rawToken=token();
     run('DELETE FROM password_resets WHERE user_id=? OR expires<?',target.id,Date.now());
     run('INSERT INTO password_resets(hash,user_id,expires,used) VALUES(?,?,?,0)',digest(rawToken),target.id,Date.now()+1800000);
     await cloudSync.flush();
     const resetUrl=(publicOrigin||origin)+'/?reset='+rawToken;
     return response(res,200,{ok:true,mode:'link',resetUrl,expiresMinutes:30,user:{id:target.id,name:target.name,email:target.email,roleLabel:describeUserRole(target)}});
    }
    if(route==='/api/owner/settings'&&req.method==='POST'){
     const b=await body(req),days=Math.max(0,Math.min(365,Math.floor(Number(b.defaultTrialDays??14)))),price=str(b.priceLabel,80)||'12 € / месяц',contact=str(b.paymentContact,600);
     const hasUnifiedSlots=b.defaultMaxSlots!==undefined;
     const maxGroups=Math.max(1,Math.min(500,Math.floor(Number((hasUnifiedSlots?b.defaultMaxSlots:b.defaultMaxGroups)??4))));
     const maxCoaches=hasUnifiedSlots?Math.max(0,maxGroups-1):Math.max(0,Math.min(200,Math.floor(Number(b.defaultMaxCoaches??Math.max(0,maxGroups-1)))));
     const unifiedSlotPrice=b.extraSlotPrice!==undefined?str(b.extraSlotPrice,30):(str(b.extraGroupPrice,30)||str(b.extraCoachPrice,30));
     const extraGroupPrice=unifiedSlotPrice,extraCoachPrice=unifiedSlotPrice;
     const ibanHolder=str(b.ibanHolder,70),ibanNumber=normalizeIban(b.ibanNumber),ibanBic=str(b.ibanBic,11).replace(/\s+/g,'').toUpperCase();
     if(ibanNumber&&!isValidIbanChecksum(ibanNumber))fail(400,'invalid_iban');
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','default_trial_days',String(days));
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','price_label',price);
     if(b.monthlyPriceLabel!==undefined){
      const mPrice=str(b.monthlyPriceLabel,80)||'15 € / месяц';
      run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','monthly_price_label',mPrice);
      run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','monthly_price_custom','1');
     }else if(!get("SELECT value FROM platform_settings WHERE key='monthly_price_custom'")?.value){
      run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','monthly_price_label',price);
     }
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','payment_contact',contact);
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','default_max_groups',String(maxGroups));
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','default_max_coaches',String(maxCoaches));
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','extra_group_price',extraGroupPrice);
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','extra_coach_price',extraCoachPrice);
     if(b.storeFeePercent!==undefined){
      const rawFee=Number(String(b.storeFeePercent).replace(',','.'));
      const feePct=Number.isFinite(rawFee)?Math.min(100,Math.max(0,Math.round(rawFee*100)/100)):15;
      run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','store_fee_percent',String(feePct));
     }
     if(b.extraSlotPeriod!==undefined){
      run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','extra_slot_period',normalizeExtraSlotPeriod(b.extraSlotPeriod));
     }
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','iban_holder',ibanHolder);
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','iban_number',ibanNumber);
     run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','iban_bic',ibanBic);
     if(b.googlePlayUrl!==undefined)run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','google_play_url',sanitizeStoreHttpsUrl(b.googlePlayUrl));
     if(b.appleStoreUrl!==undefined)run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','apple_store_url',sanitizeStoreHttpsUrl(b.appleStoreUrl));
     if(b.macStoreUrl!==undefined)run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','mac_store_url',sanitizeStoreHttpsUrl(b.macStoreUrl));
     if(b.appleAppId!==undefined)run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','apple_app_id',str(b.appleAppId,120));
     if(b.androidSha256Fingerprints!==undefined)run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','android_sha256_fingerprints',str(b.androidSha256Fingerprints,600));
     if(b.mediaRetentionDays!==undefined){
      const mDays=Math.max(0,Math.min(3650,Math.floor(Number(b.mediaRetentionDays??30))));
      run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','media_retention_days',String(mDays));
     }
     if(b.rotateWebhookSecret===true)run('INSERT OR REPLACE INTO platform_settings(key,value) VALUES(?,?)','iban_webhook_secret',randomBytes(20).toString('base64url'));
     saveStoreBillingConfig(db,b,{encryptFn:encryptStoredText});
     await runMediaRetentionSweep().catch(()=>{});
     await cloudSync.flush();
     const connectedUids=[...new Set([...sseClients].map(c=>c.userId).filter(Boolean))];
     if(connectedUids.length)broadcastToUsers(connectedUids,{kind:'state',ts:Date.now()});
     return response(res,200,{ok:true});
    }
    if(route==='/api/owner/store-billing'&&req.method==='POST'){
     const b=await body(req,131072);
     saveStoreBillingConfig(db,b,{encryptFn:encryptStoredText});
     await cloudSync.flush();
     const connectedUids=[...new Set([...sseClients].map(c=>c.userId).filter(Boolean))];
     if(connectedUids.length)broadcastToUsers(connectedUids,{kind:'state',ts:Date.now()});
     return response(res,200,{ok:true,storeBilling:getStoreBillingConfig(db,{decryptFn:decryptStoredText})});
    }
    if(route==='/api/owner/quota'&&req.method==='POST'){
     const b=await body(req),orderCode=str(b.orderCode,30),action=str(b.action,30);
     if(action==='clear_cancelled'){
      const cleared=clearCancelledAddonOrders(db);
      await cloudSync.flush();
      return response(res,200,cleared);
     }
     if(orderCode){
      if(action==='fulfill'){
       const resQ=fulfillAddonOrder(db,orderCode,'owner');
       notifyQuotaUnlocked(resQ);
      }else if(action==='cancel'){
       cancelAddonOrder(db,orderCode);
      }else if(action==='delete'){
       deleteAddonOrder(db,orderCode);
      }else fail(400,'invalid');
      await cloudSync.flush();return response(res,200,{ok:true});
     }
     const uid=str(b.userId,100),kind=str(b.kind,20)||'slot',delta=Math.trunc(Number(b.delta||0));
     if(!get("SELECT id FROM users WHERE id=? AND base_role='coach'",uid))fail(404,'not_found');
     const resQ=adjustAdminQuotaManual(db,uid,{kind,delta});
     if(resQ.unlocked)notifyQuotaUnlocked(resQ);
     await cloudSync.flush();return response(res,200,{ok:true,quota:resQ.quota});
    }
    if(route==='/api/owner/legal-ads'&&req.method==='POST'){
     const b=await body(req);
     if(b.ownerName!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('legal_owner_name',?)",str(b.ownerName,140)||'Sergej Steinhauer');
     if(b.email!==undefined){
      const le=str(b.email,254).toLowerCase();
      if(le&&!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(le))fail(400,'invalid_email');
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('legal_email',?)",le||'steptogether2027@gmail.com');
     }
     if(b.address!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('legal_address',?)",str(b.address,400));
     if(b.phone!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('legal_phone',?)",str(b.phone,60));
     if(b.vatNote!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('legal_vat_note',?)",str(b.vatNote,240));
     if(b.adsEnabled!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_enabled',?)",b.adsEnabled===true||b.adsEnabled==='1'?'1':'0');
     if(b.adsMode!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_mode',?)",b.adsMode==='admob'?'admob':'custom');
     if(b.maxPerDay!==undefined){
      const mx=Math.max(1,Math.min(20,Math.trunc(Number(b.maxPerDay)||3)));
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_max_per_day',?)",String(mx));
     }
     if(b.delaySeconds!==undefined){
      const dl=Math.max(0,Math.min(600,Math.trunc(Number(b.delaySeconds)??20)));
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_delay_seconds',?)",String(dl));
     }
     if(b.skipSeconds!==undefined){
      const sk=Math.max(0,Math.min(30,Math.trunc(Number(b.skipSeconds)??5)));
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_skip_seconds',?)",String(sk));
     }
     if(b.cooldownMinutes!==undefined){
      const cm=Math.max(0,Math.min(1440,Math.trunc(Number(b.cooldownMinutes)??180)));
      run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_cooldown_minutes',?)",String(cm));
     }
     if(b.bannerTitle!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_banner_title',?)",str(b.bannerTitle,140));
     if(b.bannerText!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_banner_text',?)",str(b.bannerText,400));
     if(b.bannerUrl!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_banner_url',?)",sanitizeStoreHttpsUrl(b.bannerUrl));
     if(b.bannerImageUrl!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_banner_image_url',?)",sanitizeStoreHttpsUrl(b.bannerImageUrl));
     if(b.admobClient!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_admob_client',?)",str(b.admobClient,80));
     if(b.admobSlot!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('ads_admob_slot',?)",str(b.admobSlot,80));
     if(b.adFreeYearPrice!==undefined)run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('adfree_year_price',?)",str(b.adFreeYearPrice,30)||'2,99');
     if(b.profanityFilterEnabled!==undefined||b.profanityCustomWords!==undefined){
      saveProfanityFilterConfig(db,{enabled:b.profanityFilterEnabled,customWords:b.profanityCustomWords});
     }
     await cloudSync.flush();
     const connectedUids=[...new Set([...sseClients].map(c=>c.userId).filter(Boolean))];
     if(connectedUids.length)broadcastToUsers(connectedUids,{kind:'state',ts:Date.now()});
     return response(res,200,{ok:true,legalAds:getLegalAndAdsConfig(db)});
    }
    if(route==='/api/owner/admin-ads'&&req.method==='POST'){
     const b=await body(req),uid=str(b.userId,100);
     if(!get("SELECT id FROM users WHERE id=? AND base_role='coach'",uid))fail(404,'not_found');
     const adsDisabled=setAdminAdsDisabled(db,uid,Boolean(b.adsDisabled));
     await cloudSync.flush();
     for(const g of all('SELECT id FROM groups WHERE owner_id=?',uid)){
      broadcastToGroup(g.id,{kind:'state',groupId:g.id,ts:Date.now()});
     }
     return response(res,200,{ok:true,userId:uid,adsDisabled});
    }
    if(route==='/api/owner/moderation/resolve'&&req.method==='POST'){
     const b=await body(req),repId=str(b.reportId,120),act=str(b.action,40)||'resolve';
     const rawRep=get('SELECT value FROM platform_settings WHERE key=?',`mod_report:${repId}`)?.value;
     if(!rawRep)fail(404,'not_found');
     let rep=null;try{rep=JSON.parse(rawRep)}catch{}
     if(!rep?.id)fail(404,'not_found');
     if(act==='delete_message'&&rep.messageId){
      const mRow=get("SELECT id,group_id,value FROM annotations WHERE id=? AND kind='message'",rep.messageId);
      if(mRow){
       let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
       run('DELETE FROM annotations WHERE id=?',mRow.id);
       if(mv.mediaId){
        const stillUsed=all("SELECT value FROM annotations WHERE group_id=? AND kind='message'",mRow.group_id).some(r=>{try{return JSON.parse(r.value||'{}')?.mediaId===mv.mediaId}catch{return false}});
        if(!stillUsed){
         const gm=get('SELECT id,storage_name FROM group_media WHERE id=?',mv.mediaId);
         if(gm){
          run('DELETE FROM group_media WHERE id=?',gm.id);
          if(gm.storage_name){
           try{unlinkSync(path.join(mediaDir,path.basename(gm.storage_name)))}catch{}
           void cloudSync.deleteMedia([gm.storage_name]);
          }
         }
        }
       }
       broadcastToGroup(mRow.group_id,{kind:'message-delete',groupId:mRow.group_id,msgIds:[mRow.id],ts:Date.now()});
      }
     }
     const updated=resolveModerationReport(db,repId,{resolution:act==='delete_message'?'deleted_message':'reviewed'});
     await cloudSync.flush();
     return response(res,200,{ok:true,report:updated});
    }
    if(route==='/api/owner/subscription'&&req.method==='POST'){
     const b=await body(req),uid=str(b.userId,100),action=str(b.action,30);
     if(!get("SELECT id FROM users WHERE id=? AND base_role='coach'",uid))fail(404,'not_found');
     const cur=get('SELECT * FROM coach_subscriptions WHERE user_id=?',uid),now=Date.now(),baseTime=cur?.expires_at&&cur.expires_at>now?cur.expires_at:now;
     let nextExpMs=0;
     if(action==='month'){
      nextExpMs=baseTime+30*86400*1000;
      run('INSERT OR REPLACE INTO coach_subscriptions(user_id,status,expires_at,note,updated_at) VALUES(?,?,?,?,?)',uid,'active',nextExpMs,'Оплачено (+30 дн.)',now);
      recordOwnerManualSubscriptionMeta(db,uid,'month',now);
     }else if(action==='year'){
      nextExpMs=baseTime+365*86400*1000;
      run('INSERT OR REPLACE INTO coach_subscriptions(user_id,status,expires_at,note,updated_at) VALUES(?,?,?,?,?)',uid,'active',nextExpMs,'Оплачено (+1 год)',now);
      recordOwnerManualSubscriptionMeta(db,uid,'year',now);
     }else if(action==='lifetime'){
      run('INSERT OR REPLACE INTO coach_subscriptions(user_id,status,expires_at,note,updated_at) VALUES(?,?,?,?,?)',uid,'lifetime',null,'Бессрочный доступ',now);
      recordOwnerManualSubscriptionMeta(db,uid,'lifetime',now);
     }else if(action==='block')run('INSERT OR REPLACE INTO coach_subscriptions(user_id,status,expires_at,note,updated_at) VALUES(?,?,?,?,?)',uid,'blocked',now,'Отключён владельцем',now);
     else fail(400,'invalid');
     await cloudSync.flush();
     broadcastToUsers([uid],{kind:'state',ts:now});
     if(action==='month'||action==='year'||action==='lifetime'){
      await push.sendToUsers([uid],lang=>({
       title:'✓ '+pushText(lang,'ownerSubExtendedTitle'),
       body:action==='lifetime'
        ?pushText(lang,'ownerSubLifetimeBody')
        :pushText(lang,'ownerSubExtendedBodyFmt').replace('{0}',formatDateForUserLang(nextExpMs,lang)),
       url:'/app/',
       tag:'sub-'+action+'-'+now
      })).catch(()=>{});
     }
     return response(res,200,{ok:true});
    }
    if(route==='/api/owner/transfer-admin'&&req.method==='POST'){
     const b=await body(req,8192);
     const fromUid=str(b?.fromUserId,100);
     const targetUidRaw=str(b?.targetUserId,100);
     const targetEmailRaw=str(b?.targetEmail,254).toLowerCase();
     const stayAsCoach=b?.stayAsCoach===true;
     let dstRow=targetUidRaw?get('SELECT * FROM users WHERE id=?',targetUidRaw):null;
     if(!dstRow&&targetEmailRaw){
      dstRow=get('SELECT * FROM users WHERE email=?',targetEmailRaw);
     }
     if(!dstRow||String(dstRow.email||'').endsWith('@invite.local'))fail(404,'target_not_found');
     const result=transferAdminOwnership(db,{
      fromUserId:fromUid,
      toUserId:dstRow.id,
      stayAsCoach,
      computeAgeFn:computeAgeYears
     });
     await cloudSync.flush();
     for(const gid of result.movedGroupIds){
      broadcastToGroup(gid,{kind:'state',groupId:gid,ts:Date.now()});
     }
     broadcastToUsers([fromUid,dstRow.id],{kind:'state',ts:Date.now()});
     return response(res,200,result);
    }
    fail(404,'not_found');
   }
   if(route==='/api/register'&&req.method==='POST'){
    limited(req,'auth',20);const b=await body(req),email=str(b.email,254).toLowerCase(),firstName=str(b.firstName,100),lastName=str(b.lastName,100),phone=str(b.phone,40),name=(firstName||lastName)?[firstName,lastName].filter(Boolean).join(' '):str(b.name,100),password=b.password;
    if(!name||!/^\S+@\S+\.\S+$/.test(email)||typeof password!=='string'||password.length<4||password.length>128)fail(400,'invalid_registration');
    const rawBirth=str(b.birthDate,10);
    let cleanBirth='';
    if(b.enforceAgeGate===true||rawBirth){
     const age=computeAgeYears(rawBirth);
     if(age===null)fail(400,'birthdate_required');
     if(age<18)fail(400,'adult_18_required',{minAge:18,age});
     cleanBirth=rawBirth;
    }
    const invitation=b.invite?get('SELECT * FROM invites WHERE hash=? AND revoked=0',digest(str(b.invite,100))):null;if(b.invite&&!invitation)fail(400,'invalid_invite');
    const salt=randomBytes(16).toString('hex'),hash=await hashPassword(password,salt),uid=id(),baseRole=invitation?'member':'coach';
    try{run('INSERT INTO users(id,email,name,salt,password_hash,base_role,created_at) VALUES(?,?,?,?,?,?,?)',uid,email,name,salt,hash,baseRole,Date.now())}catch{fail(409,'account_unavailable')}
    if(baseRole==='coach')createInitialCoachSubscription(db,uid);
    if((firstName&&lastName)||cleanBirth){const pkey=baseRole==='coach'?'coachProfile':'parentProfile';run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',uid,JSON.stringify({[pkey]:{firstName:firstName||name,lastName,phone,birthDate:cleanBirth,shareBirthday:false}}))}
    return session(req,res,{id:uid,email,name});
   }
   if(route==='/api/login'&&req.method==='POST'){
    limited(req,'auth',20);const b=await body(req),rawIdent=str(b.email,254),password=typeof b.password==='string'&&b.password.length<=128?b.password:'';
    const acctKey=rawIdent?('acct:'+(rawIdent.includes('@')?rawIdent.toLowerCase():normChildLoginName(rawIdent))):'';
    if(acctKey)checkAuthFailureLock(acctKey,10);
    if(rawIdent.includes('@')){
     const email=rawIdent.toLowerCase(),u=get('SELECT * FROM users WHERE email=?',email);
     const candidate=await hashPassword(password,u?.salt||'missing-account-salt');
     if(!u||!timingSafeEqual(Buffer.from(candidate,'hex'),Buffer.from(u.password_hash,'hex'))){if(acctKey)recordAuthFailure(acctKey,10,600000);fail(401,'wrong_login')}
     clearAuthFailures(acctKey);
     return session(req,res,{id:u.id,email:u.email,name:u.name});
    }
    const target=normChildLoginName(rawIdent);
    if(!target||!password){await hashPassword(password,'missing-account-salt');if(acctKey)recordAuthFailure(acctKey,10,600000);fail(401,'wrong_login')}
    const childUsers=all("SELECT * FROM users WHERE email LIKE 'child-%@invite.local'");
    const cands=[];
    for(const u of childUsers){
     let p={};try{p=JSON.parse(get('SELECT value FROM preferences WHERE user_id=?',u.id)?.value||'{}')}catch{}
     if(!p.childPasswordSet)continue;
     const cm=String(u.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/);
     const rootRow=cm?get("SELECT * FROM memberships WHERE id=? AND role='parent'",cm[1]):null;
     if(childLoginNameVariants(u,rootRow).has(target)){cands.push(u);if(cands.length>=10)break}
    }
    if(!cands.length){await hashPassword(password,'missing-account-salt');recordAuthFailure(acctKey,10,600000);fail(401,'wrong_login')}
    const matched=[];
    for(const u of cands){
     const candidate=await hashPassword(password,u.salt||'missing-account-salt');
     if(timingSafeEqual(Buffer.from(candidate,'hex'),Buffer.from(u.password_hash,'hex')))matched.push(u);
    }
    if(matched.length!==1){recordAuthFailure(acctKey,10,600000);fail(401,'wrong_login')}
    clearAuthFailures(acctKey);
    const mu=matched[0];
    return session(req,res,{id:mu.id,email:mu.email,name:mu.name});
   }
   if(route==='/api/join-link'&&req.method==='POST'){
    limited(req,'auth',20);const b=await body(req,700000),i=get('SELECT * FROM invites WHERE hash=? AND revoked=0',digest(str(b.token,100)));if(!i||i.role!==b.role)fail(400,'invalid_invite');
    const isPartnerInvite=i.role==='parent'&&String(i.child_id||'').startsWith('partner:');
    const linkedChildRaw=!isPartnerInvite&&i.child_id?get("SELECT * FROM memberships WHERE id=? AND role='parent'",i.child_id):null;
    const linkedChild=linkedChildRaw?resolveRootChildRow(linkedChildRaw):null;
    const firstName=str(b.firstName,100),lastName=str(b.lastName,100);
    if(!linkedChild&&(!firstName||!lastName))fail(400,'name_required');
    const joinPhone=str(b.phone,40),joinPhone2=str(b.phone2,40),joinPhone2Label=joinPhone2?str(b.phone2Label,60):'';
    if(joinPhone&&!validPhone(joinPhone))fail(400,'phone_required');
    if(joinPhone2&&!validPhone(joinPhone2))fail(400,'phone_required');
    const childPw=typeof b.password==='string'?b.password:'';
    if(linkedChild&&b.password!==undefined&&b.password!==''&&(typeof b.password!=='string'||b.password.length<4||b.password.length>128))fail(400,'invalid_registration');
    const childFirst=str(b.childFirstName,100),childLast=str(b.childLastName,100);
    const rawBirth=str(b.birthDate,10),rawChildBirth=str(b.childBirthDate,10);
    let cleanAdultBirth='',cleanChildBirth='';
    if(!linkedChild){
     if(i.role==='student'){
      if(b.enforceAgeGate===true||rawBirth){
       const sAge=computeAgeYears(rawBirth);
       if(sAge===null)fail(400,'birthdate_required');
       if(sAge<16)fail(400,'underage_require_parent',{minAge:16,age:sAge});
       cleanAdultBirth=rawBirth;
      }
     }else if(b.enforceAgeGate===true||rawBirth){
      const aAge=computeAgeYears(rawBirth);
      if(aAge===null)fail(400,'birthdate_required');
      if(aAge<18)fail(400,'adult_18_required',{minAge:18,age:aAge});
      cleanAdultBirth=rawBirth;
     }
     if(i.role==='parent'&&!isPartnerInvite&&(b.enforceAgeGate===true||rawChildBirth)){
      const cAge=computeAgeYears(rawChildBirth);
      if(cAge===null)fail(400,'child_birthdate_required');
      cleanChildBirth=rawChildBirth;
     }
    }
    const name=linkedChild?.child||`${firstName} ${lastName}`,child=i.role==='parent'&&childFirst?[childFirst,childLast].filter(Boolean).join(' '):'';
    const childDetails=i.role==='parent'&&childFirst?JSON.stringify({firstName:childFirst,lastName:childLast,birthDate:cleanChildBirth,shareBirthday:false,shareBirthdayGroup:false}):'{}';
    let user=identity(req);
    const gOwnerForJoin=i.role==='assistant'?get('SELECT owner_id FROM groups WHERE id=?',i.group_id)?.owner_id:null;
    if(!linkedChild&&i.role==='parent'){
     let existingPhone='';
     const emailLower=str(b.email,254).toLowerCase();
     const targetUid=emailLower?get('SELECT id FROM users WHERE email=?',emailLower)?.id:(user&&user.base_role!=='coach'?user.id:'');
     if(targetUid){
      try{existingPhone=JSON.parse(get('SELECT value FROM preferences WHERE user_id=?',targetUid)?.value||'{}')?.parentProfile?.phone||''}catch{}
     }
     if(!validPhone(joinPhone||existingPhone))fail(400,'phone_required');
    }
    if(linkedChild){
     user=await ensureChildUserAndMemberships(linkedChild,{password:childPw});
    }else if(!user||user.base_role==='coach'){
     const email=str(b.email,254).toLowerCase(),password=b.password;
     if(email||password!==undefined){
      if(!/^\S+@\S+\.\S+$/.test(email)||typeof password!=='string'||password.length<4||password.length>128)fail(400,'invalid_registration');
      const existing=get('SELECT * FROM users WHERE email=?',email);
      if(existing){
       const candidate=await hashPassword(password,existing.salt);
       if(!timingSafeEqual(Buffer.from(candidate,'hex'),Buffer.from(existing.password_hash,'hex')))fail(409,'account_unavailable');
       if(gOwnerForJoin&&!isExistingAssistantOfOwner(db,gOwnerForJoin,existing.id)){const q=getAdminQuotaStatus(db,gOwnerForJoin);if(q.coachesUsed>=q.maxCoaches)fail(403,'coach_limit_reached',{quota:q})}
       user={id:existing.id,name:existing.name,email:existing.email,base_role:existing.base_role};
      }else{
       if(gOwnerForJoin){const q=getAdminQuotaStatus(db,gOwnerForJoin);if(q.coachesUsed>=q.maxCoaches)fail(403,'coach_limit_reached',{quota:q})}
       const uid=id(),salt=randomBytes(16).toString('hex'),hash=await hashPassword(password,salt);
       run('INSERT INTO users(id,email,name,salt,password_hash,base_role,created_at) VALUES(?,?,?,?,?,?,?)',uid,email,name,salt,hash,'member',Date.now());
       user={id:uid,name,email,base_role:'member'};
      }
     }else{
      if(gOwnerForJoin){const q=getAdminQuotaStatus(db,gOwnerForJoin);if(q.coachesUsed>=q.maxCoaches)fail(403,'coach_limit_reached',{quota:q})}
      const uid=id(),salt=token();const hash=await hashPassword(token(),salt);
      run('INSERT INTO users(id,email,name,salt,password_hash,base_role,created_at) VALUES(?,?,?,?,?,?,?)',uid,uid+'@invite.local',name,salt,hash,'member',Date.now());
      user={id:uid,name,email:uid+'@invite.local',base_role:'member'};
     }
    }else if(gOwnerForJoin&&!isExistingAssistantOfOwner(db,gOwnerForJoin,user.id)){
     const q=getAdminQuotaStatus(db,gOwnerForJoin);if(q.coachesUsed>=q.maxCoaches)fail(403,'coach_limit_reached',{quota:q});
    }
    if(!linkedChild&&firstName&&lastName){const existingPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;const prefs=existingPrefs?JSON.parse(existingPrefs):{};if(i.role==='parent'){prefs.parentProfile={...(prefs.parentProfile||{}),firstName:prefs.parentProfile?.firstName||firstName,lastName:prefs.parentProfile?.lastName||lastName,phone:joinPhone||prefs.parentProfile?.phone||'',phone2:joinPhone2||prefs.parentProfile?.phone2||'',phone2Label:joinPhone2?(joinPhone2Label||prefs.parentProfile?.phone2Label||''):(prefs.parentProfile?.phone2Label||''),birthDate:cleanAdultBirth||prefs.parentProfile?.birthDate||'',shareBirthday:Boolean(prefs.parentProfile?.shareBirthday)}}else{if(i.role==='student')prefs.studentProfile={...(prefs.studentProfile||{}),firstName,lastName,birthDate:cleanAdultBirth||prefs.studentProfile?.birthDate||''};if(joinPhone)prefs.phone=joinPhone}run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs))}
    if(isPartnerInvite){
     const sourceParentId=i.child_id.slice(8);
     const srcRows=all("SELECT * FROM memberships WHERE user_id=? AND role='parent'",sourceParentId);
     if(!srcRows.length)fail(400,'invalid_invite');
     if(sourceParentId!==user.id){
      for(const src of srcRows){
       let srcDetails={};try{srcDetails=JSON.parse(src.details||'{}')}catch{}
       const canonicalId=srcDetails.linkedFrom||src.id;
       const already=all("SELECT id,details FROM memberships WHERE user_id=? AND group_id=? AND role='parent'",user.id,src.group_id).some(r=>{try{const d=JSON.parse(r.details||'{}');return r.id===canonicalId||d.linkedFrom===canonicalId}catch{return false}});
       if(!already){
        const linkedDetails=JSON.stringify({...srcDetails,linkedFrom:canonicalId});
        run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),user.id,src.group_id,'parent',src.child,linkedDetails);
       }
      }
     }
    }else{
     const alreadyMember=i.role==='parent'?get('SELECT id FROM memberships WHERE user_id=? AND group_id=? AND role=?',user.id,i.group_id,'parent'):null;
     if(!alreadyMember||child)run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),user.id,i.group_id,i.role,child,childDetails);
    }
    if(i.role==='student'&&typeof b.photoDataUrl==='string'&&b.photoDataUrl){
     const match=b.photoDataUrl.match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/);
     if(!match)fail(400,'invalid');
     const buf=Buffer.from(match[2],'base64');
     if(!buf.length||buf.length>450000)fail(413,'too_large');
     if(!verifyMediaMagicBytes(buf,match[1]))fail(400,'invalid_file_signature');
     const encInvitePhoto=encryptStoredBlob(db,buf);
     const photoKey=linkedChild?'child-'+linkedChild.id:'student-'+user.id;
     run('INSERT INTO user_photos(photo_key,mime,data,updated_at) VALUES(?,?,?,?) ON CONFLICT(photo_key) DO UPDATE SET mime=excluded.mime,data=excluded.data,updated_at=excluded.updated_at',photoKey,match[1],encInvitePhoto,Date.now());
    }
    return session(req,res,{id:user.id,email:user.email,name:user.name},30);
   }
   if(route==='/api/webauthn/login/options'&&req.method==='POST'){limited(req,'auth',30);return response(res,200,webauthn.loginOptions(req,publicOrigin,await body(req)))}
   if(route==='/api/webauthn/login/verify'&&req.method==='POST'){limited(req,'auth',30);const user=webauthn.loginVerify(req,publicOrigin,await body(req));return session(req,res,{id:user.id,email:user.email,name:user.name},30)}
   if(route==='/api/native-bio/login'&&req.method==='POST'){
    limited(req,'auth',30);const b=await body(req),raw=str(b.bioToken,200);
    if(raw.length<20)fail(401,'biometrics_not_enrolled');
    const u=get('SELECT u.id,u.email,u.name FROM native_bio_tokens t JOIN users u ON u.id=t.user_id WHERE t.hash=?',digest(raw));
    if(!u)fail(401,'biometrics_not_enrolled');
    return session(req,res,{id:u.id,email:u.email,name:u.name},30);
   }
   if(route==='/api/password-reset/status'&&req.method==='GET'){
    limited(req,'auth_status',40);
    const configured=isMailSystemConfigured();
    const nowMs=mailClock(),today=utcDayKey(nowMs);
    let qState=readMailQuotaState(db,{decryptText:raw=>decryptStoredText(db,raw),nowMs});
    if(configured&&qState.queue.length>0&&qState.sentToday<safeMailDailyLimit&&qState.quotaHitDay!==today){
     await runMailQueueSweep();
     qState=readMailQuotaState(db,{decryptText:raw=>decryptStoredText(db,raw),nowMs});
    }
    const quotaReached=qState.quotaHitDay===today||(qState.sentToday+qState.queue.length)>=safeMailDailyLimit;
    const nextResetAt=nextUtcMidnightMs(nowMs);
    const nextEta=quotaReached?computeActiveQueueEta(qState.queue.length,qState,nowMs,safeMailDailyLimit):null;
    return response(res,200,{
     configured,
     dailyLimit:safeMailDailyLimit,
     sentToday:qState.sentToday,
     remainingToday:quotaReached?0:Math.max(0,safeMailDailyLimit-qState.sentToday-qState.queue.length),
     queueLength:qState.queue.length,
     quotaReached,
     nextResetAt,
     nextSlotWaitSeconds:nextEta?nextEta.waitSeconds:0,
     nextSlotWaitMinutes:nextEta?nextEta.waitMinutes:0,
     nextSlotEstimatedAt:nextEta?nextEta.estimatedAt:0
    });
   }
   if(route==='/api/password-reset/request'&&req.method==='POST'){
    limited(req,'auth',10);const b=await body(req),email=str(b.email,254).toLowerCase();
    if(!/^\S+@\S+\.\S+$/.test(email))fail(400,'invalid_email');
    if(!isMailSystemConfigured())fail(503,'mail_not_configured');
    const u=get('SELECT id,email,name FROM users WHERE email=?',email);
    let nowMs=mailClock(),today=utcDayKey(nowMs);
    let qState=readMailQuotaState(db,{decryptText:raw=>decryptStoredText(db,raw),nowMs});
    if(qState.queue.length>0&&qState.sentToday<safeMailDailyLimit&&qState.quotaHitDay!==today){
     await runMailQueueSweep();
     nowMs=mailClock();today=utcDayKey(nowMs);
     qState=readMailQuotaState(db,{decryptText:raw=>decryptStoredText(db,raw),nowMs});
    }
    const quotaReachedNow=qState.quotaHitDay===today||(qState.sentToday+qState.queue.length)>=safeMailDailyLimit;
    if(!u||u.email.endsWith('@invite.local')){
     if(quotaReachedNow){
      const anonEta=computeActiveQueueEta(qState.queue.length,qState,nowMs,safeMailDailyLimit);
      return response(res,200,{ok:true,queued:true,queuePosition:anonEta.queuePosition,waitSeconds:anonEta.waitSeconds,waitMinutes:anonEta.waitMinutes,estimatedAt:anonEta.estimatedAt,dailyLimit:safeMailDailyLimit});
     }
     return response(res,200,{ok:true,queued:false});
    }
    const reqLang=normalizeAppLang(b?.lang||req.headers['x-app-lang'],'')||getUserAppLang(u.id)||'ru';
    const existingIdx=qState.queue.findIndex(it=>it.userId===u.id);
    if(existingIdx>=0){
     qState.queue[existingIdx].lang=reqLang;
     qState.queue[existingIdx].baseOrigin=publicOrigin||origin;
     writeMailQuotaState(db,qState,{encryptText:raw=>encryptStoredText(db,raw)});
     void cloudSync.flush();
     const eta=computeActiveQueueEta(existingIdx,qState,nowMs,safeMailDailyLimit);
     return response(res,200,{ok:true,queued:true,alreadyQueued:true,queuePosition:eta.queuePosition,waitSeconds:eta.waitSeconds,waitMinutes:eta.waitMinutes,estimatedAt:eta.estimatedAt,dailyLimit:safeMailDailyLimit});
    }
    const lastSentMs=Number(qState.recentByUser[u.id]||0);
    if(safeMailCooldownMs>0&&lastSentMs>0&&(nowMs-lastSentMs)<safeMailCooldownMs){
     const activeTok=get('SELECT 1 FROM password_resets WHERE user_id=? AND used=0 AND expires>?',u.id,nowMs);
     if(activeTok){
      return response(res,200,{ok:true,queued:false,recentlySent:true,cooldownRemainingSeconds:Math.max(1,Math.ceil((safeMailCooldownMs-(nowMs-lastSentMs))/1000))});
     }
    }
    if(quotaReachedNow){
     qState.queue.push({userId:u.id,email:u.email,name:u.name,lang:reqLang,queuedAt:nowMs,baseOrigin:publicOrigin||origin});
     writeMailQuotaState(db,qState,{encryptText:raw=>encryptStoredText(db,raw)});
     await cloudSync.flush();
     const eta=computeActiveQueueEta(qState.queue.length-1,qState,nowMs,safeMailDailyLimit);
     return response(res,200,{ok:true,queued:true,queuePosition:eta.queuePosition,waitSeconds:eta.waitSeconds,waitMinutes:eta.waitMinutes,estimatedAt:eta.estimatedAt,dailyLimit:safeMailDailyLimit});
    }
    const rawToken=token();
    const tokenHash=digest(rawToken);
    run('DELETE FROM password_resets WHERE user_id=? OR expires<?',u.id,nowMs);
    run('INSERT INTO password_resets(hash,user_id,expires,used) VALUES(?,?,?,0)',tokenHash,u.id,nowMs+1800000);
    const resetUrl=(publicOrigin||origin)+'/?reset='+rawToken;
    const mailCopy=buildPasswordResetEmail({lang:reqLang,name:u.name,resetUrl});
    const deliver=getMailDeliver();
    let delivery;
    try{
     delivery=await deliver({
      to:u.email,
      toName:u.name,
      subject:mailCopy.subject,
      text:mailCopy.text,
      html:mailCopy.html
     });
    }catch(err){
     run('DELETE FROM password_resets WHERE hash=?',tokenHash);
     if(isBrevoQuotaError(err)){
      qState.quotaHitDay=today;
      qState.queue.push({userId:u.id,email:u.email,name:u.name,lang:reqLang,queuedAt:nowMs,baseOrigin:publicOrigin||origin});
      writeMailQuotaState(db,qState,{encryptText:raw=>encryptStoredText(db,raw)});
      await cloudSync.flush();
      const eta=computeActiveQueueEta(qState.queue.length-1,qState,nowMs,safeMailDailyLimit);
      return response(res,200,{ok:true,queued:true,queuePosition:eta.queuePosition,waitSeconds:eta.waitSeconds,waitMinutes:eta.waitMinutes,estimatedAt:eta.estimatedAt,dailyLimit:safeMailDailyLimit});
     }
     fail(502,'mail_delivery_failed');
    }
    if(delivery&&delivery.configured===false){
     run('DELETE FROM password_resets WHERE hash=?',tokenHash);
     fail(503,'mail_not_configured');
    }
    qState.sentToday+=1;
    qState.recentByUser[u.id]=nowMs;
    writeMailQuotaState(db,qState,{encryptText:raw=>encryptStoredText(db,raw)});
    void cloudSync.flush();
    return response(res,200,{ok:true,queued:false});
   }
   if(route==='/api/password-reset/confirm'&&req.method==='POST'){
    limited(req,'auth',20);const b=await body(req),rawToken=str(b.token,200),password=b.password;
    if(!rawToken||typeof password!=='string'||password.length<4||password.length>128)fail(400,'invalid_registration');
    const row=get('SELECT pr.hash,u.id,u.email,u.name FROM password_resets pr JOIN users u ON u.id=pr.user_id WHERE pr.hash=? AND pr.used=0 AND pr.expires>?',digest(rawToken),mailClock());
    if(!row)fail(400,'reset_invalid');
    const salt=randomBytes(16).toString('hex'),hash=await hashPassword(password,salt);
    run('UPDATE users SET salt=?,password_hash=? WHERE id=?',salt,hash,row.id);
    run('UPDATE password_resets SET used=1 WHERE hash=?',row.hash);
    run('DELETE FROM sessions WHERE user_id=?',row.id);
    clearAuthFailures('acct:'+String(row.email||'').toLowerCase());
    return session(req,res,{id:row.id,email:row.email,name:row.name},30);
   }
   if(route==='/api/logout'&&req.method==='POST'){
    const b=req.headers['content-type']?.startsWith('application/json')?await body(req).catch(()=>({})):{};
    const ep=str(b?.pushEndpoint,600);
    if(ep)try{run('DELETE FROM push_subscriptions WHERE endpoint=?',ep)}catch{}
    const raw=(req.headers.cookie||'').match(/(?:^|;\s*)ourstage=([^;]+)/)?.[1];
    if(raw)run('DELETE FROM sessions WHERE hash=?',digest(raw));
    return response(res,200,{ok:true},{'Set-Cookie':'ourstage=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'});
   }
   if(route==='/api/public/delete-account'&&req.method==='POST'){
    limited(req,'auth',10);
    const b=await body(req,8192);
    const email=str(b?.email,254).toLowerCase();
    const password=typeof b?.password==='string'?b.password:'';
    if(!email||!email.includes('@')||!password)fail(400,'invalid');
    const acctKey='del:'+email;
    checkAuthFailureLock(acctKey,8);
    const u=get('SELECT * FROM users WHERE email=?',email);
    const candidate=await hashPassword(password,u?.salt||'missing-account-salt');
    if(!u||u.email.endsWith('@invite.local')||!timingSafeEqual(Buffer.from(candidate,'hex'),Buffer.from(u.password_hash,'hex'))){
     recordAuthFailure(acctKey,8,600000);
     fail(401,'wrong_login');
    }
    clearAuthFailures(acctKey);
    await purgeUserAccountCompletely(u.id);
    return response(res,200,{ok:true},{'Set-Cookie':'ourstage=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'});
   }
   if(route.startsWith('/api/')){
    const user=needUser(req);
    if(route==='/api/admin/transfer-ownership'&&req.method==='POST'){
     if(user.base_role!=='coach')fail(403,'forbidden');
     const b=await body(req,8192);
     const pw=typeof b?.password==='string'?b.password:'';
     if(!pw)fail(400,'password_required');
     const fullSrc=get('SELECT * FROM users WHERE id=?',user.id);
     if(!fullSrc)fail(404,'not_found');
     const acctKey='xfer:'+fullSrc.id;
     checkAuthFailureLock(acctKey,8);
     const cand=await hashPassword(pw,fullSrc.salt);
     if(!timingSafeEqual(Buffer.from(cand,'hex'),Buffer.from(fullSrc.password_hash,'hex'))){
      recordAuthFailure(acctKey,8,600000);
      fail(401,'wrong_login');
     }
     clearAuthFailures(acctKey);
     const targetUidRaw=str(b?.targetUserId,100);
     const targetEmailRaw=str(b?.targetEmail,254).toLowerCase();
     const stayAsCoach=b?.stayAsCoach!==false;
     let dstRow=targetUidRaw?get('SELECT * FROM users WHERE id=?',targetUidRaw):null;
     if(!dstRow&&targetEmailRaw){
      dstRow=get('SELECT * FROM users WHERE email=?',targetEmailRaw);
     }
     if(!dstRow||String(dstRow.email||'').endsWith('@invite.local'))fail(404,'target_not_found');
     const result=transferAdminOwnership(db,{
      fromUserId:fullSrc.id,
      toUserId:dstRow.id,
      stayAsCoach,
      computeAgeFn:computeAgeYears
     });
     await cloudSync.flush();
     for(const gid of result.movedGroupIds){
      broadcastToGroup(gid,{kind:'state',groupId:gid,ts:Date.now()});
     }
     broadcastToUsers([fullSrc.id,dstRow.id],{kind:'state',ts:Date.now()});
     const freshSrc=get('SELECT * FROM users WHERE id=?',fullSrc.id);
     const nextState=getWorkspaceState(db,freshSrc);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',fullSrc.id)?.theme??null;
     return response(res,200,{
      ...result,
      needsSignOut:Boolean(nextState.needsInvitation),
      state:{...nextState,appearance}
     });
    }
    if(route==='/api/billing/catalog'&&req.method==='GET'){
     const effL=normalizeAppLang(url.searchParams.get('lang')||req.headers['x-app-lang'],'')||getUserAppLang(user.id)||'ru';
     const coachSubscription=user.base_role==='coach'?await localizeCoachSubscriptionForLang(evaluateCoachSubscription(db,user),effL):null;
     return response(res,200,{ok:true,storeBilling:getPublicStoreBillingCatalog(db,user),coachSubscription});
    }
    if(route==='/api/billing/verify-google'&&req.method==='POST'){
     const b=await body(req,131072);
     const verified=await verifyGooglePlayPurchase(db,b,{decryptFn:decryptStoredText});
     if(verified.resolved.kind==='adfree'){
      const st0=getWorkspaceState(db,user);
      if(!st0?.data?.adsState?.eligible)fail(403,'forbidden');
     }
     const applied=applyVerifiedStoreEntitlement(db,user,verified);
     await cloudSync.flush();
     if(applied.kind==='adfree')notifyQuotaUnlocked({userId:user.id,kind:'adfree',untilMs:applied.untilMs});
     else if(applied.kind==='admin_sub'&&applied.addedSlots>0)notifyQuotaUnlocked({userId:user.id,kind:'group',newMax:applied.quota?.maxGroups});
     broadcastToUsers([user.id],{kind:'state',ts:Date.now()});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     const coachSubscription=user.base_role==='coach'?await localizeCoachSubscriptionForLang(evaluateCoachSubscription(db,user),getUserAppLang(user.id)||'ru'):null;
     return response(res,200,{...applied,coachSubscription,state:{...state,appearance,coachSubscription}});
    }
    if(route==='/api/billing/verify-apple'&&req.method==='POST'){
     const b=await body(req,131072);
     const verified=await verifyAppleStoreKitTransaction(db,b,{decryptFn:decryptStoredText});
     if(verified.resolved.kind==='adfree'){
      const st0=getWorkspaceState(db,user);
      if(!st0?.data?.adsState?.eligible)fail(403,'forbidden');
     }
     const applied=applyVerifiedStoreEntitlement(db,user,verified);
     await cloudSync.flush();
     if(applied.kind==='adfree')notifyQuotaUnlocked({userId:user.id,kind:'adfree',untilMs:applied.untilMs});
     else if(applied.kind==='admin_sub'&&applied.addedSlots>0)notifyQuotaUnlocked({userId:user.id,kind:'group',newMax:applied.quota?.maxGroups});
     broadcastToUsers([user.id],{kind:'state',ts:Date.now()});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     const coachSubscription=user.base_role==='coach'?await localizeCoachSubscriptionForLang(evaluateCoachSubscription(db,user),getUserAppLang(user.id)||'ru'):null;
     return response(res,200,{...applied,coachSubscription,state:{...state,appearance,coachSubscription}});
    }
    if(route==='/api/billing/restore'&&req.method==='POST'){
     const b=await body(req,262144);
     const out=await restoreStorePurchasesForUser(db,user,b,{decryptFn:decryptStoredText});
     if(out.restoredCount>0)await cloudSync.flush();
     broadcastToUsers([user.id],{kind:'state',ts:Date.now()});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     const coachSubscription=user.base_role==='coach'?await localizeCoachSubscriptionForLang(evaluateCoachSubscription(db,user),getUserAppLang(user.id)||'ru'):null;
     return response(res,200,{...out,coachSubscription,state:{...state,appearance,coachSubscription}});
    }
    requireCoachPaid(user);
    if(route==='/api/stream'&&req.method==='GET'){
     try{req.socket?.setTimeout?.(0);req.socket?.setNoDelay?.(true);req.socket?.setKeepAlive?.(true,10000)}catch{}
     res.writeHead(200,{'Content-Type':'text/event-stream; charset=utf-8','Cache-Control':'no-cache, no-store, no-transform, must-revalidate','Connection':'keep-alive','Content-Encoding':'identity','X-Accel-Buffering':'no'});
     res.flushHeaders?.();
     res.write(`retry: 1200\n: connected ${Date.now()} ${' '.repeat(2048)}\n\n`);
     const initStreamLang=normalizeAppLang(url.searchParams.get('lang')||req.headers['x-app-lang'],'')||getUserAppLang(user.id);
     if(initStreamLang)setUserAppLang(user.id,initStreamLang);
     const uaStream=String(req.headers['user-agent']||'');
     const client={res,userId:user.id,lang:initStreamLang,autoTranslate:getUserAutoTranslate(user.id),isNativeBg:uaStream.includes('BgStream')};
     sseClients.add(client);
     acknowledgeIncomingDeliveryOnSync(user);
     const cleanup=()=>{sseClients.delete(client)};
     req.on('close',cleanup);
     res.on('close',cleanup);
     res.on('error',cleanup);
     return;
    }
    if(route==='/api/webauthn/status'&&req.method==='GET')return response(res,200,webauthn.status(req,publicOrigin,user));
    if(route==='/api/webauthn/register/options'&&req.method==='POST')return response(res,200,webauthn.registerOptions(req,publicOrigin,user));
    if(route==='/api/webauthn/register/verify'&&req.method==='POST')return response(res,200,webauthn.registerVerify(req,publicOrigin,user,await body(req)));
    if(route==='/api/webauthn/credentials'&&req.method==='DELETE'){const b=req.headers['content-type']?.startsWith('application/json')?await body(req):{};return response(res,200,webauthn.removeCredentials(req,publicOrigin,user,b?.id||''))}
    if(route==='/api/native-bio/enroll'&&req.method==='POST'){
     const raw=token();
     run('INSERT INTO native_bio_tokens(hash,user_id,created_at) VALUES(?,?,?)',digest(raw),user.id,Date.now());
     return response(res,200,{ok:true,bioToken:raw});
    }
    if(route==='/api/native-bio/tokens'&&req.method==='DELETE'){
     run('DELETE FROM native_bio_tokens WHERE user_id=?',user.id);
     return response(res,200,{ok:true});
    }
    if(route==='/api/lang'&&req.method==='POST'){
     const b=await body(req,4096);
     const autoOpt=typeof b?.autoTranslate==='boolean'?b.autoTranslate:undefined;
     const savedLang=setUserAppLang(user.id,b?.lang,autoOpt);
     if(!savedLang&&autoOpt===undefined)fail(400,'invalid');
     return response(res,200,{ok:true,appLang:savedLang,autoTranslate:getUserAutoTranslate(user.id)});
    }
    if(route==='/api/translate'&&req.method==='POST'){
     const b=await body(req,65536);
     const tl=normalizeAppLang(b?.targetLang,'');
     if(!tl||!Array.isArray(b?.texts)||b.texts.length>120)fail(400,'invalid');
     const cleanTexts=b.texts.map(x=>typeof x==='string'?x.slice(0,4000):'');
     const translations=await translateBatch(db,cleanTexts,tl,{forceTranslate:b?.ownerTranslate===true});
     return response(res,200,{ok:true,targetLang:tl,translations});
    }
    if(route==='/api/state'&&req.method==='GET'){
     const reqLang=normalizeAppLang(url.searchParams.get('lang')||req.headers['x-app-lang'],'');
     if(reqLang)setUserAppLang(user.id,reqLang);
     const effLang=reqLang||getUserAppLang(user.id);
     const autoTranslate=getUserAutoTranslate(user.id);
     acknowledgeIncomingDeliveryOnSync(user);
     const state=getWorkspaceState(db,user);
     if(state?.data)state.data.autoTranslateMessages=autoTranslate;
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     const rawCoachSub=user.base_role==='coach'?evaluateCoachSubscription(db,user):null;
     const coachSubscription=rawCoachSub?await localizeCoachSubscriptionForLang(rawCoachSub,effLang||'ru'):null;
     const ua=String(req.headers['user-agent']||'');
     if(ua.includes('SyncJob')&&state?.data){
      const myId=user.id,myName=user.name;
      const notMine=item=>item?.authorId?item.authorId!==myId:(item?.author&&myName?item.author!==myName:true);
      const bgMsgs=(state.data.messages||[]).filter(notMine).map(m=>(m?.text&&String(m.text).includes('[ST_STICKER:'))?{...m,text:formatClubStickerPreview(m.text,m.lang||'en')}:m);
      let filteredData={...state.data,messages:bgMsgs,notices:(state.data.notices||[]).filter(notMine)};
      if(autoTranslate&&effLang)filteredData=await localizeStateDataForLang(db,filteredData,effLang,user.id);
      return response(res,200,{...state,data:filteredData,appLang:effLang,autoTranslate,appearance,coachSubscription});
     }
     const translations=autoTranslate&&effLang&&state?.data?await buildStateTranslationsMap(db,state.data,effLang,user.id):{};
     return response(res,200,{...state,webBuild:WEB_BUILD_VERSION,appLang:effLang,autoTranslate,translations,appearance,coachSubscription});
    }
    if(route==='/api/messages'&&req.method==='POST'){
     const b=await body(req,32768);
     const gid=str(b?.groupId,150),chatId=str(b?.chatId,150),replyToId=str(b?.replyToId,150);
     let msgText=str(b?.text,4000);
     if(!gid||!msgText)fail(400,'invalid');
     assertCleanChatText(db,msgText);
     const rawSenderLang=normalizeAppLang(b?.lang||req.headers['x-app-lang'],'')||getUserAppLang(user.id);
     const outTargetLang=CHAT_TRANSLATION_ENABLED?normalizeAppLang(b?.translateTo,''):'';
     if(outTargetLang&&outTargetLang!==rawSenderLang){
      const trOut=await translateText(db,msgText,outTargetLang,{sourceLang:rawSenderLang});
      if(trOut)msgText=str(trOut,4000)||msgText;
     }
     const effMsgLang=outTargetLang||rawSenderLang;
     const rawId=str(b?.id,150);
     const msgId=/^[a-zA-Z0-9_-]{4,150}$/.test(rawId)?rawId:('message-'+id());
     const a=groupAccess(user,gid);
     let roomVal=null;
     if(chatId){
      const roomRow=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",chatId,gid);
      if(!roomRow)fail(404,'not_found');
      try{roomVal=JSON.parse(roomRow.value||'{}')||{}}catch{roomVal={}}
      if(!isUserInChatRoom(db,gid,a.g?.owner_id,roomVal,user))fail(403,'forbidden');
      assertDirectRoomNotBlocked(gid,a.g?.owner_id,roomVal,user.id);
     }
     let rawPol={};try{rawPol=JSON.parse(a.g?.chat_policy||'{}')||{}}catch{}
     const caps=effectiveChatCaps(normalizeChatPolicy(rawPol),a.role,user.id);
     if(!caps.chat)fail(403,'forbidden');
     const lcChatPerms=getLinkedChildPermissions(db,user);
     if(lcChatPerms&&!lcChatPerms.allowChat)fail(403,'forbidden');
     let replyObj=null;
     if(replyToId){
      const refRow=get("SELECT id,value FROM annotations WHERE id=? AND group_id=? AND kind='message'",replyToId,gid);
      if(refRow){
       let refVal={};try{refVal=JSON.parse(refRow.value||'{}')||{}}catch{}
       const sameChat=(refVal.chatId||'')===(chatId||'');
       const hiddenForMe=Array.isArray(refVal.deletedFor)&&refVal.deletedFor.includes(user.id);
       if(sameChat&&!hiddenForMe){
        let refSnippet='';
        if(refVal.pollEnc){
         try{const dp=JSON.parse(decryptStoredText(db,refVal.pollEnc)||'null');if(dp?.question)refSnippet='📊 '+dp.question}catch{}
        }
        if(!refSnippet)refSnippet=decryptStoredText(db,refVal.text||'');
        replyObj={id:refRow.id,author:str(refVal.author||refVal.from||'',100),text:str(refSnippet,160)};
       }
      }
     }
     const existing=get('SELECT id,group_id,kind FROM annotations WHERE id=?',msgId);
     if(existing&&(existing.group_id!==gid||existing.kind!=='message'))fail(409,'conflict');
     const nowMs=Date.now(),nowIso=new Date(nowMs).toISOString();
     let createdNew=false;
     db.exec('BEGIN IMMEDIATE');
     try{
      if(!existing){
       const val={title:'',text:encryptStoredText(db,msgText),author:user.name,from:user.name,createdAt:nowIso,date:nowIso};
       if(effMsgLang)val.lang=effMsgLang;
       if(chatId)val.chatId=chatId;
       if(replyObj)val.replyEnc=encryptStoredText(db,JSON.stringify(replyObj));
       run('INSERT INTO annotations VALUES(?,?,?,?,?)','message',msgId,gid,user.id,JSON.stringify(val));
       if(chatId&&roomVal){
        roomVal=rescueOrphanedChatRoomOnSend(gid,a.g?.owner_id,chatId,roomVal,user,nowIso);
       }
       createdNew=true;
      }
      const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
      const prefs=rawPrefs?JSON.parse(rawPrefs):{};
      const readMap=prefs.chatReadAt&&typeof prefs.chatReadAt==='object'&&!Array.isArray(prefs.chatReadAt)?prefs.chatReadAt:{};
      readMap[gid]=Math.max(Number(readMap[gid]||0),nowMs);
      if(chatId)readMap[chatId]=Math.max(Number(readMap[chatId]||0),nowMs);
      prefs.chatReadAt=readMap;
      run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
      db.exec('COMMIT');
     }catch(err){db.exec('ROLLBACK');throw err}
     if(createdNew){
      const gName=a.g?.name||'';
      const senderLang=effMsgLang;
      const receiptKey=chatId||gid;
      const liveMsg={id:msgId,group:gid,chatId:chatId||'',title:'',text:msgText,author:user.name,from:user.name,authorId:user.id,createdAt:nowIso,date:nowIso,lang:senderLang,reactions:{},...(replyObj?{replyTo:replyObj}:{})};
      if(chatId&&roomVal){
       const rawTargetUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,roomVal.memberSpecs,roomVal);
       const targetUids=filterOutBlockedRecipients(user.id,rawTargetUids);
       const onlinePeers=targetUids.filter(uid=>uid&&uid!==user.id&&[...sseClients].some(c=>c.userId===uid));
       if(onlinePeers.length)markUsersChatDelivered(onlinePeers,receiptKey,nowMs);
       broadcastToUsers(targetUids,{kind:'message',groupId:gid,groupName:gName,chatId,chatTitle:roomVal.title||'',msgId,actorId:user.id,actorLang:senderLang,ts:nowMs,msg:liveMsg});
       const pushTargets=targetUids.filter(uid=>uid&&uid!==user.id);
       if(pushTargets.length){
        const roomLabel=roomVal.title?roomVal.title+(gName?' · '+gName:''):(gName||'');
        push.sendToUsers(pushTargets,async(lang,_sub,autoTr)=>{
         const trMsg=msgText.includes('[ST_STICKER:')?formatClubStickerPreview(msgText,senderLang||'en'):((CHAT_TRANSLATION_ENABLED&&autoTr)?await translateText(db,msgText,lang,{sourceLang:senderLang}):msgText);
         return{title:'☷ '+(roomLabel||pushText(lang,'newMessage')),body:`${user.name}: ${trMsg}`,url:'/app/?ntf='+encodeURIComponent('msg|'+msgId+'|'+gid+'|'+chatId),ntf:'msg|'+msgId+'|'+gid+'|'+chatId,tag:'msg-'+msgId};
        }).then(pRes=>{
         if(pRes?.deliveredUserIds?.length){
          const dNow=Math.max(Date.now(),nowMs);
          if(markUsersChatDelivered(pRes.deliveredUserIds,receiptKey,dNow).length){
           void cloudSync.flush();
           broadcastToUsers([user.id],{kind:'chat-receipt',groupId:gid,chatId,keys:[receiptKey],deliveredAt:dNow,readAt:0,actorId:pRes.deliveredUserIds[0],ts:dNow});
          }
         }
        }).catch(()=>{});
       }
      }else{
       const grpUids=filterOutBlockedRecipients(user.id,push.getGroupMemberUserIds(gid));
       const onlinePeers=grpUids.filter(uid=>uid&&uid!==user.id&&[...sseClients].some(c=>c.userId===uid));
       if(onlinePeers.length)markUsersChatDelivered(onlinePeers,receiptKey,nowMs);
       broadcastToGroup(gid,{kind:'message',groupId:gid,groupName:gName,chatId:'',chatTitle:'',msgId,actorId:user.id,actorLang:senderLang,ts:nowMs,msg:liveMsg});
       push.notifyGroup(gid,user.id,async(lang,_sub,autoTr)=>{
        const trMsg=msgText.includes('[ST_STICKER:')?formatClubStickerPreview(msgText,senderLang||'en'):((CHAT_TRANSLATION_ENABLED&&autoTr)?await translateText(db,msgText,lang,{sourceLang:senderLang}):msgText);
        return{title:'☷ '+pushText(lang,'newMessage')+(gName?' · '+gName:''),body:`${user.name}: ${trMsg}`,url:'/app/?ntf='+encodeURIComponent('msg|'+msgId+'|'+gid+'|'),ntf:'msg|'+msgId+'|'+gid+'|',tag:'msg-'+msgId};
       }).then(pRes=>{
        if(pRes?.deliveredUserIds?.length){
         const dNow=Math.max(Date.now(),nowMs);
         if(markUsersChatDelivered(pRes.deliveredUserIds,receiptKey,dNow).length){
          void cloudSync.flush();
          broadcastToUsers([user.id],{kind:'chat-receipt',groupId:gid,chatId:'',keys:[receiptKey],deliveredAt:dNow,readAt:0,actorId:pRes.deliveredUserIds[0],ts:dNow});
         }
        }
       }).catch(()=>{});
      }
     }
     void cloudSync.flush();
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,createdNew?201:200,{...state,appearance,messageId:msgId});
    }
    if(route==='/api/appearance'&&req.method==='PUT'){
     const appearance=(await body(req))?.theme;
     if(!themes.has(appearance))fail(400,'invalid');
     run('INSERT INTO user_appearance(user_id,theme) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET theme=excluded.theme',user.id,appearance);
     return response(res,200,{appearance});
    }
    const photoMatch=route.match(/^\/api\/photo\/([a-zA-Z0-9_-]{4,170})$/);
    if(photoMatch){
     const photoKey=photoMatch[1];
     const notifySharedPhotoChange=(pk)=>{
      if(pk.startsWith('grpphoto-')){
       broadcastToGroup(pk.slice(9),{kind:'photo',photoKey:pk,actorId:user.id,ts:Date.now()},user.id);
      }else if(pk.startsWith('chatphoto-')){
       const rRow=get("SELECT group_id,value FROM annotations WHERE id=? AND kind='chatroom'",pk.slice(10));
       if(rRow){
        const gRow=get('SELECT owner_id FROM groups WHERE id=?',rRow.group_id);
        let rv={};try{rv=JSON.parse(rRow.value||'{}')||{}}catch{}
        const uids=resolveChatRoomUserIds(db,rRow.group_id,gRow?.owner_id,rv.memberSpecs,rv);
        broadcastToUsers(uids,{kind:'photo',groupId:rRow.group_id,chatId:pk.slice(10),photoKey:pk,actorId:user.id,ts:Date.now()},user.id);
       }
      }
     };
     if(req.method==='GET'||req.method==='HEAD'){
      if(!photoAccess(user,photoKey,false))fail(403,'forbidden');
      const row=get('SELECT mime,data,updated_at FROM user_photos WHERE photo_key=?',photoKey);
      if(!row)fail(404,'not_found');
      const buf=decryptStoredBlob(db,Buffer.from(row.data));
      res.writeHead(200,{'Content-Type':row.mime,'Content-Length':buf.length,'Cache-Control':'private, max-age=86400','X-Content-Type-Options':'nosniff'});
      res.end(req.method==='HEAD'?undefined:buf);
      return;
     }
     if(req.method==='PUT'){
      if(!photoAccess(user,photoKey,true))fail(403,'forbidden');
      const b=await body(req,700000);
      const match=typeof b.dataUrl==='string'?b.dataUrl.match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/):null;
      if(!match)fail(400,'invalid');
      const plainBuf=Buffer.from(match[2],'base64');
      if(!plainBuf.length||plainBuf.length>450000)fail(413,'too_large');
      if(!verifyMediaMagicBytes(plainBuf,match[1]))fail(400,'invalid_file_signature');
      const encPhotoBuf=encryptStoredBlob(db,plainBuf);
      const now=Date.now();
      run('INSERT INTO user_photos(photo_key,mime,data,updated_at) VALUES(?,?,?,?) ON CONFLICT(photo_key) DO UPDATE SET mime=excluded.mime,data=excluded.data,updated_at=excluded.updated_at',photoKey,match[1],encPhotoBuf,now);
      notifySharedPhotoChange(photoKey);
      const state=getWorkspaceState(db,user);
      const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
      return response(res,200,{...state,appearance,photoUrl:`/api/photo/${encodeURIComponent(photoKey)}?v=${now}`});
     }
     if(req.method==='DELETE'){
      if(!photoAccess(user,photoKey,true))fail(403,'forbidden');
      run('DELETE FROM user_photos WHERE photo_key=?',photoKey);
      notifySharedPhotoChange(photoKey);
      const state=getWorkspaceState(db,user);
      const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
      return response(res,200,{...state,appearance,photoUrl:''});
     }
    }
    if(route==='/api/push/public-key'&&req.method==='GET'){
     return response(res,200,{publicKey:push.getPublicKey(),subscriptionCount:push.subscriptionCount(user.id)});
    }
    if(route==='/api/push/subscribe'&&req.method==='POST'){
     const b=await body(req);
     push.saveSubscription(user.id,{endpoint:b.endpoint,keys:b.keys,lang:str(b.lang,12)||'ru',userAgent:str(req.headers['user-agent'],200)});
     void cloudSync.flush();
     return response(res,200,{ok:true,subscriptionCount:push.subscriptionCount(user.id)});
    }
    if(route==='/api/push/fcm-subscribe'&&req.method==='POST'){
     const b=await body(req);
     push.saveFcmSubscription(user.id,{fcmToken:b.fcmToken,lang:str(b.lang,12)||'ru',userAgent:str(req.headers['user-agent'],200)});
     void cloudSync.flush();
     return response(res,200,{ok:true,fcmServerReady:push.isFcmConfigured(),subscriptionCount:push.subscriptionCount(user.id)});
    }
    if(route==='/api/push/unsubscribe'&&req.method==='POST'){
     const b=await body(req);
     push.removeSubscription(user.id,{endpoint:b.endpoint,all:b.all===true});
     void cloudSync.flush();
     return response(res,200,{ok:true,subscriptionCount:push.subscriptionCount(user.id)});
    }
    if(route==='/api/push/test'&&req.method==='POST'){
     const resPush=await push.sendToUsers([user.id],lang=>({title:pushText(lang,'testTitle'),body:pushText(lang,'testBody'),url:'/app/',tag:'push-test'}),{bypassQuietHours:true});
     return response(res,200,{ok:true,...resPush,subscriptionCount:push.subscriptionCount(user.id)});
    }
    const eventCancelMatch=route.match(/^\/api\/events\/([a-zA-Z0-9_-]{1,150})\/cancel$/);
    if(eventCancelMatch&&req.method==='PUT'){
     const eid=eventCancelMatch[1];
     const ev=get('SELECT * FROM events WHERE id=?',eid);
     if(!ev)fail(404,'not_found');
     const a=groupAccess(user,ev.group_id);
     if(a.role!=='coach'&&!(a.role==='assistant'&&(a.permissions.editAll||(a.permissions.editOwn&&own(ev.author_id,user.id)))))fail(403,'forbidden');
     const b=await body(req),cancelled=b.cancelled===true,reason=cancelled?str(b.reason,200):'',nowIso=new Date().toISOString();
     let det={};try{det=JSON.parse(ev.details||'{}')||{}}catch{}
     const nextDet={...det,cancelled,cancelledAt:cancelled?nowIso:'',cancelledBy:cancelled?user.name:'',cancelReason:reason,updatedAt:nowIso,updatedByName:user.name,updatedById:user.id,isUpdated:true};
     run('UPDATE events SET details=? WHERE id=?',JSON.stringify(nextDet),ev.id);
     broadcastToGroup(ev.group_id,{kind:'event-cancel',groupId:ev.group_id,actorId:user.id,ts:Date.now()});
     const gName=a.g?.name||'';
     push.notifyGroup(ev.group_id,user.id,async lang=>{
      const [trEv,trReason]=await Promise.all([
       translateText(db,ev.title||'',lang),
       reason?translateText(db,reason,lang):''
      ]);
      return{
       title:(cancelled?'✕ '+pushText(lang,'cancelledEvent'):'↩ '+pushText(lang,'restoredEvent'))+(gName?' · '+gName:''),
       body:`${trEv} · ${ev.date} ${ev.start}${trReason?' · '+trReason:''}`,
       url:'/app/?ntf='+encodeURIComponent(`evt|${ev.id}|${ev.group_id}|${ev.date||''}`),
       ntf:`evt|${ev.id}|${ev.group_id}|${ev.date||''}`,
       tag:`evt-cancel-${ev.id}`
      };
     }).catch(()=>{});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const eventAbsenceMatch=route.match(/^\/api\/events\/([a-zA-Z0-9_-]{1,150})\/absence$/);
    if(eventAbsenceMatch&&req.method==='PUT'){
     const eid=eventAbsenceMatch[1];
     const ev=get('SELECT * FROM events WHERE id=?',eid);
     if(!ev)fail(404,'not_found');
     const a=groupAccess(user,ev.group_id);
     if(a.role!=='parent'&&a.role!=='student')fail(403,'forbidden');
     const linkedChildAbsMatch=a.role==='student'?String(user.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/):null;
     if(linkedChildAbsMatch){
      const lcAbsPerms=getLinkedChildPermissions(db,user);
      if(!lcAbsPerms?.allowAbsence)fail(403,'forbidden');
     }
     const b=await body(req),memberKey=str(b.memberKey,150),absent=b.absent===true,reason=str(b.reason,500);
     if(absent&&!reason)fail(400,'reason_required');
     const ownedKeys=new Map();
     if(a.role==='parent'){
      for(const m of all("SELECT id,child,details FROM memberships WHERE user_id=? AND group_id=? AND role='parent'",user.id,ev.group_id)){
       let d={};try{d=JSON.parse(m.details||'{}')||{}}catch{}
       const canonId=d.linkedFrom||m.id;
       const canonRow=d.linkedFrom?get('SELECT child,details FROM memberships WHERE id=?',d.linkedFrom):m;
       let cd=d;if(canonRow&&canonRow!==m){try{cd=JSON.parse(canonRow.details||'{}')||{}}catch{}}
       const childFull=[cd.firstName,cd.lastName].filter(Boolean).join(' ').trim()||canonRow?.child||m.child;
       ownedKeys.set('child-'+canonId,childFull);
      }
     }else if(linkedChildAbsMatch){
      const rootId=linkedChildAbsMatch[1];
      ownedKeys.set('child-'+rootId,user.name);
      for(const pm of all("SELECT id,details FROM memberships WHERE group_id=? AND role='parent'",ev.group_id)){
       let pd={};try{pd=JSON.parse(pm.details||'{}')||{}}catch{}
       if(pm.id===rootId||pd.sameChildOf===rootId)ownedKeys.set('child-'+(pd.linkedFrom||pm.id),user.name);
      }
     }else{
      for(const sm of all("SELECT id FROM memberships WHERE user_id=? AND group_id=? AND role='student'",user.id,ev.group_id)){
       ownedKeys.set('student-'+sm.id,user.name);
      }
     }
     if(!memberKey||!ownedKeys.has(memberKey))fail(403,'forbidden');
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     const prefs=rawPrefs?JSON.parse(rawPrefs):{};
     const pp=prefs.parentProfile||{};
     const senderName=[pp.firstName,pp.lastName].filter(Boolean).join(' ').trim()||user.name;
     const childName=ownedKeys.get(memberKey)||senderName;
     let det={};try{det=JSON.parse(ev.details||'{}')||{}}catch{}
     const absences=det.absences&&typeof det.absences==='object'&&!Array.isArray(det.absences)?{...det.absences}:{};
     const nowIso=new Date().toISOString();
     if(absent){
      absences[memberKey]={status:'absent',reason,childName,reportedBy:a.role==='parent'?senderName:'',reportedById:user.id,updatedAt:nowIso};
     }else{
      delete absences[memberKey];
     }
     det.absences=absences;
     run('UPDATE events SET details=? WHERE id=?',JSON.stringify(det),ev.id);
     broadcastToGroup(ev.group_id,{kind:'event-absence',groupId:ev.group_id,eventId:ev.id,actorId:user.id,ts:Date.now()},user.id);
     const staffUids=[a.g?.owner_id];
     for(const ar of all("SELECT user_id FROM memberships WHERE group_id=? AND role='assistant'",ev.group_id)){
      if(ar.user_id)staffUids.push(ar.user_id);
     }
     const notifyTargets=[...new Set(staffUids)].filter(uid=>uid&&uid!==user.id);
     if(notifyTargets.length){
      const gName=a.g?.name||'';
      const whoText=a.role==='parent'&&senderName&&senderName!==childName?`${childName} (${senderName})`:childName;
      push.sendToUsers(notifyTargets,async lang=>{
       let ts='';
       try{ts=new Intl.DateTimeFormat(lang||'en',{day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit',hourCycle:'h23',timeZone:'Europe/Berlin'}).format(new Date(nowIso))}catch{}
       const [trEv,trReason]=await Promise.all([
        translateText(db,ev.title||'',lang),
        absent&&reason?translateText(db,reason.replace(/\s+/g,' '),lang):''
       ]);
       return{
        title:(absent?'✕ '+pushText(lang,'absenceReported'):'✓ '+pushText(lang,'absenceCleared'))+(gName?' · '+gName:''),
        body:`${whoText} · ${trEv} (${ev.date} ${ev.start})${absent&&trReason?' — '+trReason:''}${ts?' · '+ts:''}`,
        url:'/app/?ntf='+encodeURIComponent(`evt|${ev.id}|${ev.group_id}|${ev.date||''}`),
        ntf:`evt|${ev.id}|${ev.group_id}|${ev.date||''}`,
        tag:`evt-abs-${ev.id}-${memberKey}`
       };
      }).catch(()=>{});
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    if(route==='/api/state'&&req.method==='PUT'){
     const reqBody=await body(req,262144);
     const ops=Array.isArray(reqBody?.ops)?reqBody.ops:[];
     const prevEvents=new Map(),prevAtt=new Map(),prevPay=new Map(),prevNotice=new Map(),prevMsg=new Map();
     for(const op of ops){
      const idVal=str(op?.value?.id,150);if(!idVal)continue;
      if(op.entity==='event')prevEvents.set(idVal,get('SELECT id,group_id,title,date,start,end FROM events WHERE id=?',idVal)||null);
      else if(op.entity==='attendance')prevAtt.set(idVal,get("SELECT value FROM annotations WHERE id=? AND kind='attendance'",idVal)?.value||null);
      else if(op.entity==='payment')prevPay.set(idVal,Boolean(get("SELECT 1 FROM annotations WHERE id=? AND kind='payment'",idVal)));
      else if(op.entity==='notice')prevNotice.set(idVal,Boolean(get("SELECT 1 FROM annotations WHERE id=? AND kind='notice'",idVal)));
      else if(op.entity==='message')prevMsg.set(idVal,Boolean(get("SELECT 1 FROM annotations WHERE id=? AND kind='message'",idVal)));
     }
     const nextState=saveWorkspaceState(db,user,reqBody,groupAccess);
     const touchedGroups=new Set(ops.map(op=>str(op?.value?.group||op?.value?.groupId,150)).filter(Boolean));
     for(const tGid of touchedGroups)broadcastToGroup(tGid,{kind:'state',groupId:tGid,actorId:user.id,ts:Date.now()});
     const resolveMemberUsers=(groupId,memberKey)=>{
      const uids=[];
      if(memberKey.startsWith('child-')){
       const mid=memberKey.slice(6);
       const pRows=all("SELECT id,user_id,child,details FROM memberships WHERE group_id=? AND role='parent'",groupId);
       for(const r of pRows){
        let d={};try{d=JSON.parse(r.details||'{}')||{}}catch{}
        if(r.id===mid||d.linkedFrom===mid){
         if(r.user_id)uids.push(r.user_id);
         const rootId=d.sameChildOf||d.linkedFrom||r.id;
         const cu=get('SELECT id FROM users WHERE email=?','child-'+rootId+'@invite.local')||get('SELECT id FROM users WHERE email=?','child-'+r.id+'@invite.local');
         if(cu?.id)uids.push(cu.id);
        }
       }
       const targetRow=pRows.find(r=>r.id===mid);
       const label=targetRow?.child||'';
       return{uids:[...new Set(uids)],label};
      }
      if(memberKey.startsWith('student-')){
       const smid=memberKey.slice(8);
       const row=get("SELECT m.user_id,u.name FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.id=? AND m.group_id=? AND m.role='student'",smid,groupId);
       if(row?.user_id)uids.push(row.user_id);
       return{uids,label:row?.name||''};
      }
      return{uids:[],label:''};
     };
     Promise.resolve().then(async()=>{
      const groupNameOf=gid=>get('SELECT name FROM groups WHERE id=?',gid)?.name||'';
      const newSeriesBuckets=new Map();
      for(const op of ops){
       const v=op?.value;if(!v||!op.entity)continue;
       if(op.entity==='event'){
        const oldEv=prevEvents.get(v.id);
        if(!oldEv){
         const sId=str(v.seriesId,100);
         const bk=sId?`${v.group}:${sId}`:`single:${v.id}`;
         if(!newSeriesBuckets.has(bk))newSeriesBuckets.set(bk,[]);
         newSeriesBuckets.get(bk).push(v);
        }else if(oldEv.date!==v.date||oldEv.start!==v.time||oldEv.title!==v.title){
         const gName=groupNameOf(v.group);
         await push.notifyGroup(v.group,user.id,async lang=>{
          const trTitle=await translateText(db,v.title||'',lang);
          return{title:'🔔 '+pushText(lang,'updatedEvent')+(gName?' · '+gName:''),body:`${trTitle} · ${v.date} ${v.time}`,url:'/app/?ntf='+encodeURIComponent(`evt|${v.id}|${v.group}|${v.date||''}`),ntf:`evt|${v.id}|${v.group}|${v.date||''}`,tag:'evt-'+v.id};
         });
        }
       }else if(op.entity==='notice'&&!prevNotice.get(v.id)){
        const gName=groupNameOf(v.group);
        await push.notifyGroup(v.group,user.id,async lang=>{
         const [trT,trB]=await Promise.all([v.title?translateText(db,v.title,lang):'',v.text?translateText(db,v.text,lang):'']);
         return{title:'☷ '+pushText(lang,'newNotice')+(gName?' · '+gName:''),body:(trT?trT+': ':'')+(trB||''),url:'/app/?ntf='+encodeURIComponent(`ntc|${v.id}|${v.group}`),ntf:`ntc|${v.id}|${v.group}`,tag:'ntc-'+v.id};
        });
       }else if(op.entity==='message'&&!prevMsg.get(v.id)){
        const gName=groupNameOf(v.group);
        await push.notifyGroup(v.group,user.id,async lang=>{
         const trB=await translateText(db,v.text||'',lang);
         return{title:'☷ '+pushText(lang,'newMessage')+(gName?' · '+gName:''),body:`${user.name}: ${trB}`,url:'/app/?ntf='+encodeURIComponent(`msg|${v.id}|${v.group}|${v.chatId||''}`),ntf:`msg|${v.id}|${v.group}|${v.chatId||''}`,tag:'msg-'+v.id};
        });
       }else if(op.entity==='payment'&&!prevPay.get(v.id)){
        const gName=groupNameOf(v.group);
        const recIds=[...new Set(all("SELECT DISTINCT m.user_id,u.email,m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=? AND m.role IN ('parent','student')",v.group).filter(r=>!(r.role==='student'&&/^child-[a-zA-Z0-9_-]+@invite\.local$/.test(String(r.email||'')))).map(r=>r.user_id).filter(uid=>uid&&uid!==user.id))];
        if(recIds.length)await push.sendToUsers(recIds,async lang=>{
         const trT=await translateText(db,v.title||'',lang);
         return{title:'€ '+pushText(lang,'newPayment')+(gName?' · '+gName:''),body:`${trT}${v.amount?' · '+v.amount:''} · ${v.dueDate}`,url:'/app/?ntf='+encodeURIComponent(`pay|${v.id}|${v.group}`),ntf:`pay|${v.id}|${v.group}`,tag:'pay-'+v.id};
        });
       }else if(op.entity==='attendance'){
        let oldEntries={};try{oldEntries=JSON.parse(prevAtt.get(v.id)||'{}')?.entries||{}}catch{}
        const newEntries=v.entries&&typeof v.entries==='object'?v.entries:{};
        const gName=groupNameOf(v.group);
        const keys=new Set([...Object.keys(oldEntries),...Object.keys(newEntries)]);
        for(const mk of keys){
         const prevHere=Boolean(oldEntries[mk]),nextHere=Boolean(newEntries[mk]);
         if(prevHere===nextHere)continue;
         const {uids,label}=resolveMemberUsers(v.group,mk);
         const targets=uids.filter(uid=>uid&&uid!==user.id);
         if(targets.length){
          await push.sendToUsers(targets,lang=>({title:(nextHere?'✓ ':'! ')+(label?label+' — ':'')+pushText(lang,nextHere?'attPresent':'attAbsent'),body:`${gName?gName+' · ':''}${v.date}`,url:'/app/?ntf='+encodeURIComponent(`att|${v.group}`),ntf:`att|${v.group}`,tag:`att-${v.group}-${mk}`}));
         }
        }
       }
      }
      for(const [,arr] of newSeriesBuckets){
       const first=arr[0];if(!first)continue;
       const gName=groupNameOf(first.group);
       const isSeries=arr.length>1;
       await push.notifyGroup(first.group,user.id,async lang=>{
        const trTitle=await translateText(db,first.title||'',lang);
        return{title:(isSeries?'🔁 '+pushText(lang,'newSeries'):'🔔 '+pushText(lang,'newEvent'))+(gName?' · '+gName:''),body:`${trTitle}${isSeries?' ('+arr.length+')':''} · ${first.date} ${first.time}`,url:'/app/?ntf='+encodeURIComponent(`evt|${first.id}|${first.group}|${first.date||''}`),ntf:`evt|${first.id}|${first.group}|${first.date||''}`,tag:isSeries?'series-'+(first.seriesId||first.id):'evt-'+first.id};
       });
      }
     }).catch(()=>{});
     return response(res,200,nextState);
    }
    if(route==='/api/workspace'&&req.method==='GET'){
     const groups=all(`SELECT DISTINCT g.id,g.name,g.owner_id,u.name as coach FROM groups g JOIN users u ON u.id=g.owner_id LEFT JOIN memberships m ON m.group_id=g.id WHERE g.owner_id=? OR m.user_id=?`,user.id,user.id).map(g=>({...g,role:g.owner_id===user.id?'coach':groupAccess(user,g.id).role,permissions:groupAccess(user,g.id).permissions}));
     const events=groups.flatMap(g=>all('SELECT * FROM events WHERE group_id=? ORDER BY date,start',g.id));
     const members=groups.filter(g=>g.role==='coach').flatMap(g=>all('SELECT m.id,m.group_id,m.role,m.child,m.permissions,u.name FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=?',g.id).map(m=>({...m,permissions:JSON.parse(m.permissions)})));
     const children=all('SELECT group_id,child FROM memberships WHERE user_id=? AND role=?',user.id,'parent');return response(res,200,{user,groups,events,members,children});
    }
    if(route==='/api/groups'&&req.method==='POST'){if(user.base_role!=='coach')fail(403,'forbidden');const q=getAdminQuotaStatus(db,user.id);if(q.groupsUsed>=q.maxGroups)fail(403,'group_limit_reached',{quota:q});const b=await body(req),name=str(b.name,100);if(!name)fail(400,'invalid');const gid=id();run('INSERT INTO groups(id,owner_id,name) VALUES(?,?,?)',gid,user.id,name);return response(res,201,{id:gid,name})}
    if(route==='/api/ads/event'&&req.method==='POST'){
     const b=await body(req,4096);
     const evKind=(b?.type==='click'||b?.kind==='click')?'click':'impression';
     const st=getWorkspaceState(db,user);
     if(st?.data?.adsState?.eligible){
      recordAdEvent(db,evKind);
     }
     return response(res,200,{ok:true});
    }
    if(route==='/api/account/delete'&&req.method==='POST'){
     const b=await body(req,8192);
     const fullRow=get('SELECT * FROM users WHERE id=?',user.id);
     if(!fullRow)fail(404,'not_found');
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     let prefs={};try{prefs=rawPrefs?JSON.parse(rawPrefs):{}}catch{}
     const isInviteLocal=String(fullRow.email||'').endsWith('@invite.local');
     const requiresPw=!isInviteLocal||Boolean(prefs.childPasswordSet);
     if(requiresPw){
      const pw=typeof b?.password==='string'?b.password:'';
      if(!pw)fail(400,'password_required');
      const acctKey='delacct:'+fullRow.id;
      checkAuthFailureLock(acctKey,8);
      const cand=await hashPassword(pw,fullRow.salt);
      if(!timingSafeEqual(Buffer.from(cand,'hex'),Buffer.from(fullRow.password_hash,'hex'))){
       recordAuthFailure(acctKey,8,600000);
       fail(401,'wrong_login');
      }
      clearAuthFailures(acctKey);
     }else if(b?.confirmDelete!==true){
      fail(400,'confirm_required');
     }
     await purgeUserAccountCompletely(fullRow.id);
     return response(res,200,{ok:true},{'Set-Cookie':'ourstage=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'});
    }
    if(route==='/api/moderation/report'&&req.method==='POST'){
     const b=await body(req,16384);
     const gid=str(b?.groupId,150),chatId=str(b?.chatId,150),messageId=str(b?.messageId,150);
     const reason=str(b?.reason,60)||'other',details=str(b?.details,400);
     let targetUserId=str(b?.targetUserId,100),targetUserName='',groupName='',snippet='';
     if(gid){
      const gRow=get('SELECT id,name,owner_id FROM groups WHERE id=?',gid);
      if(gRow){
       groupName=gRow.name||'';
       if(gRow.owner_id!==user.id&&!get('SELECT 1 FROM memberships WHERE user_id=? AND group_id=?',user.id,gid))fail(403,'forbidden');
      }
     }
     if(messageId){
      const mRow=get("SELECT id,group_id,author_id,value FROM annotations WHERE id=? AND kind='message'",messageId);
      if(mRow){
       if(!targetUserId&&mRow.author_id)targetUserId=mRow.author_id;
       let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
       targetUserName=str(mv.author||mv.from,140);
       const plainTxt=decryptStoredText(db,mv.text||'');
       snippet=str(plainTxt||(mv.mediaId?'[Медиафайл]':mv.pollEnc?'[Голосование]':''),220);
       const delArr=Array.isArray(mv.deletedFor)?[...mv.deletedFor]:[];
       if(!delArr.includes(user.id)){
        delArr.push(user.id);
        mv.deletedFor=delArr;
        run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(mv),mRow.id);
       }
      }
     }
     if(targetUserId&&!targetUserName){
      targetUserName=get('SELECT name FROM users WHERE id=?',targetUserId)?.name||'';
     }
     const report=createModerationReport(db,{
      reporterId:user.id,
      reporterName:user.name,
      targetUserId,
      targetUserName,
      groupId:gid,
      groupName,
      chatId,
      messageId,
      messageSnippet:snippet,
      reason,
      details
     });
     await cloudSync.flush();
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,201,{ok:true,reportId:report.id,state:{...state,appearance}});
    }
    if((route==='/api/moderation/block'||route==='/api/moderation/unblock')&&req.method==='POST'){
     const b=await body(req,4096);
     const targetUid=str(b?.targetUserId,100);
     if(!targetUid||targetUid===user.id)fail(400,'invalid');
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     let prefs={};try{prefs=rawPrefs?JSON.parse(rawPrefs):{}}catch{}
     const curList=Array.isArray(prefs.blockedUserIds)?prefs.blockedUserIds.filter(x=>typeof x==='string'&&x&&x!==user.id):[];
     const nextSet=new Set(curList);
     if(route.endsWith('/block'))nextSet.add(targetUid);
     else nextSet.delete(targetUid);
     prefs.blockedUserIds=[...nextSet].slice(0,200);
     run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
     await cloudSync.flush();
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{ok:true,blockedUserIds:prefs.blockedUserIds,state:{...state,appearance}});
    }
    if(route==='/api/adfree/orders'&&req.method==='POST'){
     const st0=getWorkspaceState(db,user);
     if(!st0?.data?.adsState?.eligible)fail(403,'forbidden');
     const order=createOrReuseAddonOrder(db,user,{kind:'adfree',qty:1});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,201,{order,state:{...state,appearance}});
    }
    const adFreeOrderMatch=route.match(/^\/api\/adfree\/orders\/(ST-[A-Za-z0-9]{6})(?:\/(claim))?$/);
    if(adFreeOrderMatch){
     const code=adFreeOrderMatch[1].toUpperCase(),subAct=adFreeOrderMatch[2]||'';
     if(!subAct&&req.method==='GET'){
      const order=getAddonOrderForUser(db,user.id,code);
      if(!order||order.kind!=='adfree')fail(404,'not_found');
      return response(res,200,{order,adFree:getUserAdFreeRecord(db,user.id)});
     }
     if(subAct==='claim'&&req.method==='POST'){
      await body(req).catch(()=>({}));
      const order=claimAddonOrderSent(db,user.id,code);
      const state=getWorkspaceState(db,user);
      const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
      return response(res,200,{order,state:{...state,appearance}});
     }
    }
    if(route==='/api/quota'&&req.method==='GET'){
     if(user.base_role!=='coach')fail(403,'forbidden');
     return response(res,200,{quota:getAdminQuotaStatus(db,user.id)});
    }
    if(route==='/api/quota/orders'&&req.method==='POST'){
     if(user.base_role!=='coach')fail(403,'forbidden');
     const b=await body(req);
     const order=createOrReuseAddonOrder(db,user,{kind:str(b.kind,20),qty:b.qty});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,201,{order,state:{...state,appearance}});
    }
    const quotaOrderMatch=route.match(/^\/api\/quota\/orders\/(ST-[A-Za-z0-9]{6})(?:\/(claim))?$/);
    if(quotaOrderMatch){
     if(user.base_role!=='coach')fail(403,'forbidden');
     const code=quotaOrderMatch[1].toUpperCase(),subAct=quotaOrderMatch[2]||'';
     if(!subAct&&req.method==='GET'){
      const order=getAddonOrderForUser(db,user.id,code);
      if(!order)fail(404,'not_found');
      return response(res,200,{order,quota:getAdminQuotaStatus(db,user.id)});
     }
     if(subAct==='claim'&&req.method==='POST'){
      await body(req).catch(()=>({}));
      const order=claimAddonOrderSent(db,user.id,code);
      const state=getWorkspaceState(db,user);
      const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
      return response(res,200,{order,state:{...state,appearance}});
     }
    }
    const groupMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})$/);
    if(groupMatch&&req.method==='DELETE'){
     const gid=groupMatch[1],a=groupAccess(user,gid);
     if(a.role!=='coach'&&!(a.role==='assistant'&&a.permissions.deleteGroups))fail(403,'forbidden');
     const storedFiles=all('SELECT storage_name FROM group_media WHERE group_id=?',gid).map(r=>r.storage_name);
     const groupChatPhotoKeys=all("SELECT id FROM annotations WHERE group_id=? AND kind='chatroom'",gid).map(r=>'chatphoto-'+r.id);
     db.exec('BEGIN IMMEDIATE');
     try{
      run('DELETE FROM user_photos WHERE photo_key=?','grpphoto-'+gid);
      for(const cpk of groupChatPhotoKeys)run('DELETE FROM user_photos WHERE photo_key=?',cpk);
      run('DELETE FROM group_media WHERE group_id=?',gid);
      run('DELETE FROM annotations WHERE group_id=?',gid);
      run('DELETE FROM events WHERE group_id=?',gid);
      run('DELETE FROM invites WHERE group_id=?',gid);
      run('DELETE FROM memberships WHERE group_id=?',gid);
      run('DELETE FROM groups WHERE id=?',gid);
      db.exec('COMMIT');
     }catch(error){db.exec('ROLLBACK');throw error}
     for(const sf of storedFiles){if(sf)try{unlinkSync(path.join(mediaDir,path.basename(sf)))}catch{}}
     void cloudSync.deleteMedia(storedFiles);
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    if(route==='/api/admin-settings'&&req.method==='PUT'){
     if(user.base_role!=='coach')fail(403,'forbidden');
     const b=await body(req);
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     const prefs=rawPrefs?JSON.parse(rawPrefs):{};
     prefs.keepArchiveOnRemove=b.keepArchiveOnRemove===true;
     run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    if(route==='/api/group-paypal'&&req.method==='PUT'){
     const b=await body(req),gid=str(b.groupId,150);
     const rawPP=typeof b.paypalUrl==='string'?b.paypalUrl.trim().slice(0,300):'';
     const cleanPP=rawPP?sanitizePayPalUrl(rawPP):'';
     if(rawPP&&!cleanPP)fail(400,'invalid');
     if(gid){
      const a=groupAccess(user,gid);
      if(a.role!=='coach'&&a.role!=='assistant')fail(403,'forbidden');
      const gOwnerId=a.g?.owner_id||'';
      const rawMy=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
      const myPrefs=rawMy?JSON.parse(rawMy):{};
      const urlMap=myPrefs.groupPayPalUrls&&typeof myPrefs.groupPayPalUrls==='object'&&!Array.isArray(myPrefs.groupPayPalUrls)?myPrefs.groupPayPalUrls:{};
      const prevPP=sanitizePayPalUrl(Object.hasOwn(urlMap,gid)?urlMap[gid]:(myPrefs.defaultPayPalUrl||''));
      if(cleanPP){
       urlMap[gid]=cleanPP;
       myPrefs.defaultPayPalUrl=cleanPP;
      }else{
       delete urlMap[gid];
      }
      myPrefs.groupPayPalUrls=urlMap;
      run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(myPrefs));
      for(const pRow of all("SELECT id,author_id,value FROM annotations WHERE group_id=? AND kind='payment'",gid)){
       const rowOwner=pRow.author_id||gOwnerId;
       if(rowOwner!==user.id)continue;
       try{
        const pv=JSON.parse(pRow.value||'{}');
        const curPP=sanitizePayPalUrl(pv.paypalUrl||'');
        if(!curPP||curPP===prevPP){
         pv.paypalUrl=cleanPP;
         run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(pv),pRow.id);
        }
       }catch{}
      }
      broadcastToGroup(gid,{kind:'payment-paypal',groupId:gid,actorId:user.id,ts:Date.now()},user.id);
     }else{
      const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
      const prefs=rawPrefs?JSON.parse(rawPrefs):{};
      prefs.defaultPayPalUrl=cleanPP;
      run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    if(route==='/api/ui-layout'&&req.method==='PUT'){
     const b=await body(req);
     const dev=b?.device==='mobile'?'mobile':'desktop';
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     let prefs={};try{prefs=rawPrefs?JSON.parse(rawPrefs):{}}catch{}
     const curLayout=normalizeUiLayout(prefs.uiLayout);
     if(b?.reset===true){
      if(b?.group&&UI_LAYOUT_GROUPS.includes(b.group))curLayout[dev][b.group]=[];
      else curLayout[dev]=normalizeUiLayoutSlot({});
     }else if(b?.slot&&typeof b.slot==='object'&&!Array.isArray(b.slot)){
      curLayout[dev]=normalizeUiLayoutSlot({...curLayout[dev],...b.slot});
     }else if(b?.group&&UI_LAYOUT_GROUPS.includes(b.group)){
      const single=normalizeUiLayoutSlot({[b.group]:b.order});
      curLayout[dev][b.group]=single[b.group];
     }else fail(400,'invalid_layout_group');
     prefs.uiLayout=curLayout;
     run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
     await cloudSync.flush();
     return response(res,200,{ok:true,device:dev,uiLayout:curLayout});
    }
    if(route==='/api/profile-birthday'&&req.method==='PUT'){
     const b=await body(req);
     const linkedChildMatch=String(user.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/);
     if(linkedChildMatch){
      const rootRow=get('SELECT details FROM memberships WHERE id=?',linkedChildMatch[1]);
      let rd={};try{rd=JSON.parse(rootRow?.details||'{}')||{}}catch{}
      const cAge=computeAgeYears(rd.birthDate);
      if(cAge===null||cAge<18)fail(403,'forbidden');
     }
     const rawBd=b?.birthDate!==undefined?str(b.birthDate,10):undefined;
     if(rawBd){
      const age=computeAgeYears(rawBd);
      if(age===null)fail(400,'invalid_birthdate');
      const minAge=user.base_role==='coach'||all("SELECT 1 FROM memberships WHERE user_id=? AND role='assistant'",user.id).length?18:16;
      if(age<minAge)fail(400,minAge===18?'adult_18_required':'underage_require_parent');
     }
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     const prefs=rawPrefs?JSON.parse(rawPrefs):{};
     const isCoachOwner=user.base_role==='coach';
     const hasAsst=all("SELECT 1 FROM memberships WHERE user_id=? AND role='assistant'",user.id).length>0;
     const pKey=isCoachOwner?'coachProfile':hasAsst?'assistantProfile':'studentProfile';
     const curP=prefs[pKey]&&typeof prefs[pKey]==='object'?prefs[pKey]:{};
     if(rawBd!==undefined)curP.birthDate=rawBd;
     if(typeof b?.shareBirthday==='boolean')curP.shareBirthday=b.shareBirthday;
     prefs[pKey]=curP;
     run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
     const gRows=isCoachOwner?all('SELECT id as group_id FROM groups WHERE owner_id=?',user.id):all('SELECT DISTINCT group_id FROM memberships WHERE user_id=? AND group_id IS NOT NULL',user.id);
     for(const gr of gRows)broadcastToGroup(gr.group_id,{kind:'profile-bday',groupId:gr.group_id,actorId:user.id,ts:Date.now()},user.id);
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const eventIcsMatch=route.match(/^\/api\/events\/([a-zA-Z0-9_-]{1,150})\/ics$/);
    if(eventIcsMatch&&(req.method==='GET'||req.method==='HEAD')){
     const eid=eventIcsMatch[1];
     const ev=get('SELECT * FROM events WHERE id=?',eid);
     if(!ev)fail(404,'not_found');
     const a=groupAccess(user,ev.group_id);
     let det={};try{det=JSON.parse(ev.details||'{}')||{}}catch{}
     const gName=a.g?.name||'StepTogether';
     const escIcs=v=>String(v??'').replace(/\\/g,'\\\\').replace(/\r?\n/g,'\\n').replace(/;/g,'\\;').replace(/,/g,'\\,');
     const cleanDate=String(ev.date||'').replace(/-/g,'');
     const cleanStart=String(ev.start||'17:00').replace(':','')+'00';
     const cleanEnd=String(ev.end||'18:00').replace(':','')+'00';
     const nowStamp=new Date().toISOString().replace(/[-:]/g,'').replace(/\.\d{3}Z$/,'Z');
     const descParts=[`StepTogether · ${gName}`];
     if(det.gather)descParts.push(`⌖ ${det.gather}`);
     if(det.outfit)descParts.push(`♧ ${det.outfit}`);
     if(det.bring)descParts.push(`＋ ${det.bring}`);
     const icsLines=[
      'BEGIN:VCALENDAR',
      'VERSION:2.0',
      'PRODID:-//StepTogether//Dance Schedule//EN',
      'CALSCALE:GREGORIAN',
      'METHOD:PUBLISH',
      'BEGIN:VEVENT',
      `UID:${ev.id}@steptogether.onrender.com`,
      `DTSTAMP:${nowStamp}`,
      `DTSTART:${cleanDate}T${cleanStart}`,
      `DTEND:${cleanDate}T${cleanEnd}`,
      `SUMMARY:${escIcs((ev.title||'StepTogether')+(gName?' · '+gName:''))}`,
      ...(det.place?[`LOCATION:${escIcs(det.place)}`]:[]),
      `DESCRIPTION:${escIcs(descParts.join('\n'))}`,
      'BEGIN:VALARM',
      'TRIGGER:-PT60M',
      'ACTION:DISPLAY',
      `DESCRIPTION:${escIcs(ev.title||'StepTogether')}`,
      'END:VALARM',
      'END:VEVENT',
      'END:VCALENDAR'
     ];
     const icsBuf=Buffer.from(icsLines.join('\r\n')+'\r\n','utf8');
     res.writeHead(200,{
      'Content-Type':'text/calendar; charset=utf-8',
      'Content-Disposition':`attachment; filename="StepTogether-${cleanDate||'event'}.ics"`,
      'Content-Length':icsBuf.length,
      'Cache-Control':'no-store',
      'X-Content-Type-Options':'nosniff'
     });
     res.end(req.method==='HEAD'?undefined:icsBuf);
     return;
    }
    if(route==='/api/reminder-settings'&&req.method==='PUT'){
     const b=await body(req);
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     const prefs=rawPrefs?JSON.parse(rawPrefs):{};
     const validLead=n=>Number.isInteger(n)&&n>=1&&n<=10080;
     const validHHMM=v=>typeof v==='string'&&/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(v.trim());
     const curRem=prefs.reminderSettings&&typeof prefs.reminderSettings==='object'?prefs.reminderSettings:{notifyNewEvents:true,leadMinutes:[1440,60]};
     curRem.notifyNewEvents=true;
     if(Array.isArray(b.leadMinutes))curRem.leadMinutes=[...new Set(b.leadMinutes.map(x=>Math.trunc(Number(x))).filter(validLead))].sort((a,b)=>b-a).slice(0,12);
     if(typeof b.quietHoursEnabled==='boolean')curRem.quietHoursEnabled=b.quietHoursEnabled;
     if(validHHMM(b.quietStart))curRem.quietStart=b.quietStart.trim();
     else if(!validHHMM(curRem.quietStart))curRem.quietStart='22:00';
     if(validHHMM(b.quietEnd))curRem.quietEnd=b.quietEnd.trim();
     else if(!validHHMM(curRem.quietEnd))curRem.quietEnd='07:00';
     if(typeof b.timeZone==='string')curRem.timeZone=str(b.timeZone,64);
     if(b.tzOffsetMin!==undefined&&Number.isFinite(Number(b.tzOffsetMin)))curRem.tzOffsetMin=Math.max(-840,Math.min(840,Math.trunc(Number(b.tzOffsetMin))));
     prefs.reminderSettings=curRem;
     if(typeof b.dismissKey==='string'&&b.dismissKey.trim()){
      const seen=prefs.seenEventAlerts&&typeof prefs.seenEventAlerts==='object'&&!Array.isArray(prefs.seenEventAlerts)?prefs.seenEventAlerts:{};
      seen[b.dismissKey.trim().slice(0,200)]=Date.now();
      const entries=Object.entries(seen).sort((a,b)=>Number(b[1])-Number(a[1])).slice(0,200);
      prefs.seenEventAlerts=Object.fromEntries(entries);
     }
     run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const paymentPaidMatch=route.match(/^\/api\/payments\/([a-zA-Z0-9_-]{1,150})\/paid$/);
    if(paymentPaidMatch&&req.method==='PUT'){
     const pid=paymentPaidMatch[1],b=await body(req),paid=b.paid===true,rejectClaim=b.rejectClaim===true;
     const rawKeys=Array.isArray(b.memberKeys)&&b.memberKeys.length?b.memberKeys:[b.memberKey];
     const targetKeys=[...new Set(rawKeys.map(k=>str(k,150)).filter(Boolean))];
     if(!targetKeys.length||targetKeys.some(mk=>!/^(?:child|student)-[a-zA-Z0-9_-]{1,140}$/.test(mk)))fail(400,'invalid');
     const row=get("SELECT * FROM annotations WHERE id=? AND kind='payment'",pid);
     if(!row)fail(404,'not_found');
     const a=groupAccess(user,row.group_id);
     const rowOwnerId=row.author_id||a.g?.owner_id||'';
     if((a.role!=='coach'&&a.role!=='assistant')||rowOwnerId!==user.id)fail(403,'forbidden');
     const val=JSON.parse(row.value||'{}');
     const paidEntries=val.paidEntries&&typeof val.paidEntries==='object'&&!Array.isArray(val.paidEntries)?val.paidEntries:{};
     const claimedEntries=val.claimedEntries&&typeof val.claimedEntries==='object'&&!Array.isArray(val.claimedEntries)?val.claimedEntries:{};
     const nowIso=new Date().toISOString();
     for(const mk of targetKeys){
      if(paid){
       paidEntries[mk]={paid:true,paidAt:nowIso,claimedAt:claimedEntries[mk]?.claimedAt||'',markedBy:user.name};
       delete claimedEntries[mk];
      }else if(rejectClaim){
       delete paidEntries[mk];
       claimedEntries[mk]={status:'rejected',rejectedAt:nowIso,rejectedBy:user.name};
      }else{
       delete paidEntries[mk];
       delete claimedEntries[mk];
      }
     }
     val.paidEntries=paidEntries;
     val.claimedEntries=claimedEntries;
     run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(val),pid);
     const uids=[],memberLabels=[];
     const pRows=all("SELECT id,user_id,child,details FROM memberships WHERE group_id=? AND role='parent'",row.group_id);
     for(const mk of targetKeys){
      if(mk.startsWith('child-')){
       const mid=mk.slice(6);
       for(const r of pRows){
        let d={};try{d=JSON.parse(r.details||'{}')||{}}catch{}
        if(r.id===mid||d.linkedFrom===mid){
         if(r.user_id)uids.push(r.user_id);
         const rootId=d.sameChildOf||d.linkedFrom||r.id;
         const cu=null;
         if(cu?.id)uids.push(cu.id);
        }
       }
       const cRow=pRows.find(r=>r.id===mid);
       if(cRow){
        let cd={};try{cd=JSON.parse(cRow.details||'{}')||{}}catch{}
        const fullLbl=[cd.firstName,cd.lastName].filter(Boolean).join(' ').trim()||cRow.child;
        if(fullLbl&&!memberLabels.includes(fullLbl))memberLabels.push(fullLbl);
       }
      }else if(mk.startsWith('student-')){
       const sm=get("SELECT m.user_id,u.name FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.id=? AND m.group_id=? AND m.role='student'",mk.slice(8),row.group_id);
       if(sm?.user_id)uids.push(sm.user_id);
       if(sm?.name&&!memberLabels.includes(sm.name))memberLabels.push(sm.name);
      }
     }
     broadcastToGroup(row.group_id,{kind:rejectClaim?'payment-rejected':'payment-paid',groupId:row.group_id,paymentId:pid,actorId:user.id,ts:Date.now()},user.id);
     const targets=[...new Set(uids)].filter(uid=>uid&&uid!==user.id);
     if(targets.length&&(paid||rejectClaim)){
      const gName=get('SELECT name FROM groups WHERE id=?',row.group_id)?.name||'';
      const whoSuffix=memberLabels.length?' · '+memberLabels.join(', '):'';
      if(paid){
       push.sendToUsers(targets,async lang=>{
        const trT=await translateText(db,val.title||'',lang);
        return{title:'✓ '+pushText(lang,'paidConfirmed')+(gName?' · '+gName:''),body:trT+whoSuffix,url:'/app/?ntf='+encodeURIComponent(`pay|${pid}|${row.group_id}`),ntf:`pay|${pid}|${row.group_id}`,tag:'paid-'+pid+'-'+targetKeys[0]};
       }).catch(()=>{});
      }else if(rejectClaim){
       push.sendToUsers(targets,async lang=>{
        const trT=await translateText(db,val.title||'',lang);
        return{title:'✕ '+pushText(lang,'payRejected')+(gName?' · '+gName:''),body:trT+whoSuffix,url:'/app/?ntf='+encodeURIComponent(`pay|${pid}|${row.group_id}`),ntf:`pay|${pid}|${row.group_id}`,tag:'payrej-'+pid+'-'+targetKeys[0]};
       }).catch(()=>{});
      }
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const paymentClaimMatch=route.match(/^\/api\/payments\/([a-zA-Z0-9_-]{1,150})\/claim$/);
    if(paymentClaimMatch&&req.method==='PUT'){
     const pid=paymentClaimMatch[1],b=await body(req),action=b.action==='unclaim'?'unclaim':'claim';
     const row=get("SELECT * FROM annotations WHERE id=? AND kind='payment'",pid);
     if(!row)fail(404,'not_found');
     const a=groupAccess(user,row.group_id);
     if(a.role!=='parent'&&a.role!=='student')fail(403,'forbidden');
     const ownedKeys=new Map();
     if(a.role==='parent'){
      const myRows=all("SELECT id,child,details FROM memberships WHERE user_id=? AND group_id=? AND role='parent'",user.id,row.group_id);
      for(const m of myRows){
       let d={};try{d=JSON.parse(m.details||'{}')||{}}catch{}
       const canonId=d.linkedFrom||m.id;
       const canonRow=d.linkedFrom?get('SELECT child,details FROM memberships WHERE id=?',d.linkedFrom):m;
       let cd=d;if(canonRow&&canonRow!==m){try{cd=JSON.parse(canonRow.details||'{}')||{}}catch{}}
       const childFull=[cd.firstName,cd.lastName].filter(Boolean).join(' ').trim()||canonRow?.child||m.child;
       ownedKeys.set('child-'+canonId,childFull);
      }
     }else{
      const linkedMatch=String(user.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/);
      if(linkedMatch){
       const rootRowForPay=get('SELECT details FROM memberships WHERE id=?',linkedMatch[1]);
       let rDet={};try{rDet=JSON.parse(rootRowForPay?.details||'{}')||{}}catch{}
       const rAge=computeAgeYears(rDet.birthDate);
       if(rAge===null||rAge<18)fail(403,'forbidden');
      }
      if(linkedMatch){
       const rootId=linkedMatch[1];
       ownedKeys.set('child-'+rootId,user.name);
       for(const pm of all("SELECT id,details FROM memberships WHERE group_id=? AND role='parent'",row.group_id)){
        let pd={};try{pd=JSON.parse(pm.details||'{}')||{}}catch{}
        if(pm.id===rootId||pd.sameChildOf===rootId)ownedKeys.set('child-'+(pd.linkedFrom||pm.id),user.name);
       }
      }else{
       for(const sm of all("SELECT id FROM memberships WHERE user_id=? AND group_id=? AND role='student'",user.id,row.group_id)){
        ownedKeys.set('student-'+sm.id,user.name);
       }
      }
     }
     const rawKeys=Array.isArray(b.memberKeys)&&b.memberKeys.length?b.memberKeys:[b.memberKey];
     const reqKeys=[...new Set(rawKeys.map(k=>str(k,150)).filter(Boolean))];
     if(!reqKeys.length||reqKeys.some(k=>!ownedKeys.has(k)))fail(403,'forbidden');
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     const prefs=rawPrefs?JSON.parse(rawPrefs):{};
     const pp=prefs.parentProfile||{};
     const senderName=[pp.firstName,pp.lastName].filter(Boolean).join(' ').trim()||user.name;
     const val=JSON.parse(row.value||'{}');
     const paidEntries=val.paidEntries&&typeof val.paidEntries==='object'&&!Array.isArray(val.paidEntries)?val.paidEntries:{};
     const claimedEntries=val.claimedEntries&&typeof val.claimedEntries==='object'&&!Array.isArray(val.claimedEntries)?val.claimedEntries:{};
     const nowIso=new Date().toISOString(),batchId='clm-'+Date.now();
     const kidsNames=[...new Set(reqKeys.map(k=>ownedKeys.get(k)).filter(Boolean))];
     const totalText=str(b.totalText,40);
     for(const mk of reqKeys){
      if(action==='unclaim'){
       delete claimedEntries[mk];
      }else if(!paidEntries[mk]?.paid){
       claimedEntries[mk]={status:'claimed',batchId,claimedAt:nowIso,claimedBy:senderName,claimedById:user.id,childName:ownedKeys.get(mk)||'',kidsLabel:kidsNames.join(', '),totalText};
      }
     }
     val.claimedEntries=claimedEntries;
     run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(val),pid);
     broadcastToGroup(row.group_id,{kind:'payment-claimed',groupId:row.group_id,paymentId:pid,actorId:user.id,ts:Date.now()},user.id);
     if(action==='claim'){
      const rowOwnerId=row.author_id||a.g?.owner_id||'';
      const notifyTargets=[rowOwnerId].filter(uid=>uid&&uid!==user.id);
      if(notifyTargets.length){
       const gName=a.g?.name||'';
       push.sendToUsers(notifyTargets,async lang=>{let ts='';try{ts=new Intl.DateTimeFormat(lang||'en',{day:'2-digit',month:'2-digit',year:'numeric',hour:'2-digit',minute:'2-digit',hourCycle:'h23',timeZone:'Europe/Berlin'}).format(new Date(nowIso))}catch{}const trT=await translateText(db,val.title||'',lang);return{title:'💳 '+pushText(lang,'payClaimed')+(gName?' · '+gName:''),body:`${kidsNames.join(', ')} (${senderName}) · ${trT}${totalText?' · '+totalText:''}${ts?' · '+ts:''}`,url:'/app/?ntf='+encodeURIComponent(`pay|${pid}|${row.group_id}`),ntf:`pay|${pid}|${row.group_id}`,tag:'payclm-'+pid+'-'+user.id}}).catch(()=>{});
      }
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const memberMoveMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/members\/((?:child|student|assistant)-[a-zA-Z0-9_-]{1,150})\/move$/);
    if(memberMoveMatch&&req.method==='POST'){
     const gid=memberMoveMatch[1],memberKey=memberMoveMatch[2],b=await body(req),targetGroupId=str(b.targetGroupId,150),copy=b.copy===true;
     if(!targetGroupId||targetGroupId===gid)fail(400,'invalid');
     if(groupAccess(user,gid).role!=='coach'||groupAccess(user,targetGroupId).role!=='coach')fail(403,'forbidden');
     let movedAssistantId='';
     const affectedMoveUsers=new Set();
     db.exec('BEGIN IMMEDIATE');
     try{
      if(memberKey.startsWith('child-')){
       const cid=memberKey.slice(6);
       const parentRows=all("SELECT id,user_id,child,details FROM memberships WHERE group_id=? AND role='parent'",gid);
       const groupRows=parentRows.filter(r=>{if(r.id===cid)return true;try{return JSON.parse(r.details||'{}').linkedFrom===cid}catch{return false}});
       if(!groupRows.length)fail(404,'not_found');
       const canonical=groupRows.find(r=>r.id===cid)||groupRows[0];
       let baseDet={};try{baseDet=JSON.parse(canonical.details||'{}')}catch{}
       delete baseDet.linkedFrom;
       const rootChildId=baseDet.sameChildOf||cid;
       const childUser=get('SELECT id FROM users WHERE email=?','child-'+rootChildId+'@invite.local')||get('SELECT id FROM users WHERE email=?','child-'+cid+'@invite.local');
       if(copy){
        const alreadyInTarget=all("SELECT id,details FROM memberships WHERE group_id=? AND role='parent'",targetGroupId).some(r=>{if(r.id===rootChildId)return true;try{const d=JSON.parse(r.details||'{}');return d.sameChildOf===rootChildId}catch{return false}});
        if(!alreadyInTarget){
         const newCid=id();
         const copyDet={...baseDet,sameChildOf:rootChildId};
         run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',newCid,canonical.user_id,targetGroupId,'parent',canonical.child,JSON.stringify(copyDet));
         for(const r of groupRows){
          if(r.id===canonical.id)continue;
          let pd={};try{pd=JSON.parse(r.details||'{}')}catch{}
          run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),r.user_id,targetGroupId,'parent',r.child,JSON.stringify({...pd,linkedFrom:newCid,sameChildOf:rootChildId}));
         }
         if(childUser&&!get("SELECT 1 FROM memberships WHERE user_id=? AND group_id=? AND role='student'",childUser.id,targetGroupId)){
          run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),childUser.id,targetGroupId,'student','','{}');
         }
         const oldPhoto=get('SELECT mime,data,updated_at FROM user_photos WHERE photo_key=?','child-'+cid)||get('SELECT mime,data,updated_at FROM user_photos WHERE photo_key=?','child-'+rootChildId);
         if(oldPhoto)run('INSERT INTO user_photos(photo_key,mime,data,updated_at) VALUES(?,?,?,?) ON CONFLICT(photo_key) DO UPDATE SET mime=excluded.mime,data=excluded.data,updated_at=excluded.updated_at','child-'+newCid,oldPhoto.mime,oldPhoto.data,Date.now());
        }
       }else{
        for(const r of groupRows)run('UPDATE memberships SET group_id=? WHERE id=?',targetGroupId,r.id);
        if(childUser)run("UPDATE memberships SET group_id=? WHERE user_id=? AND group_id=? AND role='student'",targetGroupId,childUser.id,gid);
        run('UPDATE invites SET group_id=? WHERE child_id=?',targetGroupId,cid);
       }
      }else if(memberKey.startsWith('student-')){
       const mid=memberKey.slice(8);
       const m=get("SELECT id,user_id FROM memberships WHERE id=? AND group_id=? AND role='student'",mid,gid);
       if(!m)fail(404,'not_found');
       affectedMoveUsers.add(m.user_id);
       if(copy){
        if(!get("SELECT 1 FROM memberships WHERE user_id=? AND group_id=? AND role='student'",m.user_id,targetGroupId)){
         run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),m.user_id,targetGroupId,'student','','{}');
        }
       }else run('UPDATE memberships SET group_id=? WHERE id=?',targetGroupId,m.id);
      }else if(memberKey.startsWith('assistant-')){
       const mid=memberKey.slice(10);
       const m=get("SELECT id,user_id,permissions FROM memberships WHERE id=? AND group_id=? AND role='assistant'",mid,gid);
       if(!m)fail(404,'not_found');
       affectedMoveUsers.add(m.user_id);
       const existingTarget=get("SELECT id FROM memberships WHERE user_id=? AND group_id=? AND role='assistant'",m.user_id,targetGroupId);
       if(copy){
        if(!existingTarget){
         movedAssistantId=id();
         run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,permissions,details) VALUES(?,?,?,?,?,?,?)',movedAssistantId,m.user_id,targetGroupId,'assistant','',m.permissions||'{}','{}');
        }else{
         movedAssistantId=existingTarget.id;
        }
       }else{
        if(existingTarget){
         movedAssistantId=existingTarget.id;
         run('DELETE FROM memberships WHERE id=?',m.id);
        }else{
         movedAssistantId=m.id;
         run('UPDATE memberships SET group_id=? WHERE id=?',targetGroupId,m.id);
        }
       }
      }
      db.exec('COMMIT');
     }catch(error){db.exec('ROLLBACK');throw error}
     broadcastToGroup(gid,{kind:'member-move',groupId:gid,actorId:user.id,ts:Date.now()},user.id);
     broadcastToGroup(targetGroupId,{kind:'member-move',groupId:targetGroupId,actorId:user.id,ts:Date.now()},user.id);
     if(affectedMoveUsers.size)broadcastToUsers([...affectedMoveUsers],{kind:'member-move',groupId:targetGroupId,actorId:user.id,ts:Date.now()});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance,...(movedAssistantId?{assistantId:movedAssistantId}:{})});
    }
    const archiveActionMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/archive\/([a-zA-Z0-9_-]{1,150})(?:\/(restore))?$/);
    if(archiveActionMatch&&(req.method==='POST'||req.method==='DELETE')){
     const gid=archiveActionMatch[1],aid=archiveActionMatch[2],isRestore=archiveActionMatch[3]==='restore';
     if(groupAccess(user,gid).role!=='coach')fail(403,'forbidden');
     const row=get("SELECT id,value FROM annotations WHERE id=? AND group_id=? AND kind='archive'",aid,gid);
     if(!row)fail(404,'not_found');
     const arch=JSON.parse(row.value||'{}');
     db.exec('BEGIN IMMEDIATE');
     try{
      if(isRestore&&req.method==='POST'){
       if(arch.kind==='child'&&Array.isArray(arch.rows)){
        for(const r of arch.rows)run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',r.id,r.user_id,gid,'parent',r.child,r.details||'{}');
        if(arch.childUserId)run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),arch.childUserId,gid,'student','','{}');
       }else if(arch.kind==='student'&&arch.userId){
        run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',arch.membershipId||id(),arch.userId,gid,'student','','{}');
       }
       run('DELETE FROM annotations WHERE id=?',row.id);
      }else if(!isRestore&&req.method==='DELETE'){
       if(arch.photoKey&&arch.kind==='child')run('DELETE FROM user_photos WHERE photo_key=?',arch.photoKey);
       run('DELETE FROM annotations WHERE id=?',row.id);
      }else fail(405,'method');
      db.exec('COMMIT');
     }catch(error){db.exec('ROLLBACK');throw error}
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const memberRemoveMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/members\/((?:child|student|assistant)-[a-zA-Z0-9_-]{1,150})$/);
    if(memberRemoveMatch&&req.method==='DELETE'){
     const gid=memberRemoveMatch[1],memberKey=memberRemoveMatch[2],a=groupAccess(user,gid);
     if(a.role!=='coach')fail(403,'forbidden');
     const adminPrefs=JSON.parse(get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value||'{}');
     const keepArchive=adminPrefs.keepArchiveOnRemove===true;
     const affectedUsers=new Set();
     db.exec('BEGIN IMMEDIATE');
     try{
      if(memberKey.startsWith('child-')){
       const cid=memberKey.slice(6);
       const parentRows=all("SELECT id,user_id,child,details FROM memberships WHERE group_id=? AND role='parent'",gid);
       const toRemove=parentRows.filter(r=>{if(r.id===cid)return true;try{return JSON.parse(r.details||'{}').linkedFrom===cid}catch{return false}});
       if(!toRemove.length)fail(404,'not_found');
       const childUser=get('SELECT id FROM users WHERE email=?','child-'+cid+'@invite.local');
       if(keepArchive){
        const canonical=toRemove.find(r=>r.id===cid)||toRemove[0];
        let det={};try{det=JSON.parse(canonical.details||'{}')}catch{}
        const displayName=[det.firstName,det.lastName].filter(Boolean).join(' ').trim()||canonical.child;
        run('INSERT INTO annotations VALUES(?,?,?,?,?)','archive','arch-'+id(),gid,user.id,JSON.stringify({kind:'child',name:displayName,photoKey:'child-'+cid,rows:toRemove,childUserId:childUser?.id||'',archivedAt:new Date().toISOString()}));
       }
       for(const r of toRemove){affectedUsers.add(r.user_id);run('DELETE FROM memberships WHERE id=?',r.id)}
       if(childUser){affectedUsers.add(childUser.id);run('DELETE FROM memberships WHERE user_id=? AND group_id=?',childUser.id,gid)}
       run('UPDATE invites SET revoked=1 WHERE child_id=?',cid);
       if(!keepArchive)run('DELETE FROM user_photos WHERE photo_key=?','child-'+cid);
       for(const n of all("SELECT id,value FROM annotations WHERE group_id=? AND kind='attendance'",gid)){
        try{const v=JSON.parse(n.value||'{}');if(v.entries&&Object.hasOwn(v.entries,memberKey)){delete v.entries[memberKey];run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(v),n.id)}}catch{}
       }
      }else if(memberKey.startsWith('student-')){
       const mid=memberKey.slice(8);
       const m=get("SELECT m.id,m.user_id,u.name FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.id=? AND m.group_id=? AND m.role='student'",mid,gid);
       if(!m)fail(404,'not_found');
       if(keepArchive){
        run('INSERT INTO annotations VALUES(?,?,?,?,?)','archive','arch-'+id(),gid,user.id,JSON.stringify({kind:'student',name:m.name,membershipId:m.id,userId:m.user_id,photoKey:'student-'+m.user_id,archivedAt:new Date().toISOString()}));
       }
       affectedUsers.add(m.user_id);
       run('DELETE FROM memberships WHERE id=?',m.id);
       if(!keepArchive&&!get('SELECT 1 FROM memberships WHERE user_id=?',m.user_id))run('DELETE FROM user_photos WHERE photo_key=?','student-'+m.user_id);
       for(const n of all("SELECT id,value FROM annotations WHERE group_id=? AND kind='attendance'",gid)){
        try{const v=JSON.parse(n.value||'{}');if(v.entries&&Object.hasOwn(v.entries,memberKey)){delete v.entries[memberKey];run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(v),n.id)}}catch{}
       }
      }else if(memberKey.startsWith('assistant-')){
       const mid=memberKey.slice(10);
       const m=get("SELECT id,user_id FROM memberships WHERE id=? AND group_id=? AND role='assistant'",mid,gid);
       if(!m)fail(404,'not_found');
       affectedUsers.add(m.user_id);
       run('DELETE FROM memberships WHERE id=?',m.id);
      }
      for(const uid of affectedUsers){
       const urow=get('SELECT base_role FROM users WHERE id=?',uid);
       if(urow&&urow.base_role!=='coach'&&!get('SELECT 1 FROM memberships WHERE user_id=?',uid)){
        run('DELETE FROM sessions WHERE user_id=?',uid);
       }
      }
      run('UPDATE invites SET revoked=1 WHERE group_id=? AND revoked=0',gid);
      db.exec('COMMIT');
     }catch(error){db.exec('ROLLBACK');throw error}
     broadcastToGroup(gid,{kind:'member-remove',groupId:gid,actorId:user.id,ts:Date.now()},user.id);
     if(affectedUsers.size)broadcastToUsers([...affectedUsers],{kind:'member-remove',groupId:gid,actorId:user.id,ts:Date.now()});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    if(route==='/api/invites'&&req.method==='POST'){
     const b=await body(req),a=groupAccess(user,b.group),role=b.role;if(!['parent','student','assistant'].includes(role))fail(400,'invalid');if(a.role!=='coach'&&!(a.role==='assistant'&&((role==='parent'&&a.permissions.inviteParents)||(role==='student'&&a.permissions.inviteStudents))))fail(403,'forbidden');
     if(role==='assistant'){const q=getAdminQuotaStatus(db,a.g.owner_id);if(q.coachesUsed>=q.maxCoaches)fail(403,'coach_limit_reached',{quota:q})}
     if(b.rotate===true)run("UPDATE invites SET revoked=1 WHERE group_id=? AND role=? AND revoked=0 AND child_id=''",b.group,role);
     const old=role!=='assistant'&&b.rotate!==true?get("SELECT token FROM invites WHERE group_id=? AND role=? AND revoked=0 AND child_id=''",b.group,role):null;
     const raw=old?.token||token();if(!old)run('INSERT INTO invites(hash,group_id,role,revoked,token) VALUES(?,?,?,0,?)',digest(raw),b.group,role,raw);const inviteUrl=origin+'/?invite='+raw;return response(res,201,{url:inviteUrl,qrSvgDataUrl:encodeQrSvgDataUrl(inviteUrl),role,group:a.g.name});
    }
    if(route==='/api/child-invite'&&req.method==='POST'){
     const b=await body(req),childId=str(b.childId,150).replace(/^child-/,''),m=get('SELECT * FROM memberships WHERE id=? AND user_id=? AND role=?',childId,user.id,'parent');if(!m)fail(403,'forbidden');
     const rootRow=resolveRootChildRow(m);
     if(b.rotate===true){
      run("UPDATE invites SET revoked=1 WHERE child_id=? AND role='student' AND revoked=0",rootRow.id);
      if(m.id!==rootRow.id)run("UPDATE invites SET revoked=1 WHERE child_id=? AND role='student' AND revoked=0",m.id);
     }
     const old=b.rotate!==true?get("SELECT token FROM invites WHERE child_id=? AND role='student' AND revoked=0",rootRow.id):null;
     const raw=old?.token||token();if(!old)run('INSERT INTO invites(hash,group_id,role,revoked,token,child_id) VALUES(?,?,?,0,?,?)',digest(raw),rootRow.group_id,'student',raw,rootRow.id);const inviteUrl=origin+'/?invite='+raw;return response(res,201,{url:inviteUrl,qrSvgDataUrl:encodeQrSvgDataUrl(inviteUrl),group:get('SELECT name FROM groups WHERE id=?',rootRow.group_id).name,child:rootRow.child});
    }
    if(route==='/api/parent/child-password'&&req.method==='PUT'){
     const b=await body(req),childId=str(b.childId,150).replace(/^child-/,''),pw=b.password;
     if(typeof pw!=='string'||pw.length<4||pw.length>128)fail(400,'invalid_registration');
     const m=get('SELECT * FROM memberships WHERE id=? AND user_id=? AND role=?',childId,user.id,'parent');if(!m)fail(403,'forbidden');
     const rootRow=resolveRootChildRow(m);
     const cu=await ensureChildUserAndMemberships(rootRow,{password:pw});
     run('DELETE FROM sessions WHERE user_id=?',cu.id);
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance,ok:true});
    }
    if(route==='/api/account/child-password'&&req.method==='PUT'){
     if(!/^child-([a-zA-Z0-9_-]+)@invite\.local$/.test(String(user.email||'')))fail(403,'forbidden');
     const lcPwPerms=getLinkedChildPermissions(db,user);
     if(lcPwPerms&&!lcPwPerms.allowPasswordChange)fail(403,'forbidden');
     const b=await body(req),pw=b.password;
     if(typeof pw!=='string'||pw.length<4||pw.length>128)fail(400,'invalid_registration');
     const salt=randomBytes(16).toString('hex'),hash=await hashPassword(pw,salt);
     run('UPDATE users SET salt=?,password_hash=? WHERE id=?',salt,hash,user.id);
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     const prefs=rawPrefs?JSON.parse(rawPrefs):{};
     prefs.childPasswordSet=true;
     prefs.childPasswordEnc=encryptChildPassword(db,pw);
     run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
     for(const gr of all('SELECT DISTINCT group_id FROM memberships WHERE user_id=? AND group_id IS NOT NULL',user.id)){
      broadcastToGroup(gr.group_id,{kind:'child-password',groupId:gr.group_id,actorId:user.id,ts:Date.now()},user.id);
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance,ok:true});
    }
    if(route==='/api/parent/child-permissions'&&req.method==='PUT'){
     const b=await body(req),childId=str(b.childId,150).replace(/^child-/,'');
     const m=get('SELECT * FROM memberships WHERE id=? AND user_id=? AND role=?',childId,user.id,'parent');
     if(!m)fail(403,'forbidden');
     const nextPerms=normalizeChildPermissions(b.permissions);
     let oldDet={};try{oldDet=JSON.parse(m.details||'{}')||{}}catch{}
     const canonicalId=oldDet.linkedFrom||m.id,rootSameKey=oldDet.sameChildOf||canonicalId;
     const affectedGroups=new Set([m.group_id]);
     db.exec('BEGIN IMMEDIATE');
     try{
      for(const row of all("SELECT id,group_id,details FROM memberships WHERE role='parent'")){
       let rd={};try{rd=JSON.parse(row.details||'{}')||{}}catch{}
       const rCanon=rd.linkedFrom||row.id,rSame=rd.sameChildOf||rCanon;
       if(row.id===m.id||rCanon===canonicalId||rSame===rootSameKey){
        rd.childPermissions=nextPerms;
        run('UPDATE memberships SET details=? WHERE id=?',JSON.stringify(rd),row.id);
        if(row.group_id)affectedGroups.add(row.group_id);
       }
      }
      db.exec('COMMIT');
     }catch(err){db.exec('ROLLBACK');throw err}
     const childUser=get('SELECT id FROM users WHERE email IN (?,?)','child-'+rootSameKey+'@invite.local','child-'+canonicalId+'@invite.local');
     if(childUser?.id)broadcastToUsers([childUser.id],{kind:'child-permissions',actorId:user.id,ts:Date.now()});
     for(const gid of affectedGroups)broadcastToGroup(gid,{kind:'child-permissions',groupId:gid,actorId:user.id,ts:Date.now()},user.id);
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance,ok:true});
    }
    if(route==='/api/partner-invite'&&req.method==='POST'){
     const b=await body(req),rows=all("SELECT * FROM memberships WHERE user_id=? AND role='parent'",user.id);
     if(!rows.length)fail(403,'forbidden');
     const key='partner:'+user.id;
     if(b.rotate===true)run("UPDATE invites SET revoked=1 WHERE child_id=? AND role='parent' AND revoked=0",key);
     const old=b.rotate!==true?get("SELECT token FROM invites WHERE child_id=? AND role='parent' AND revoked=0",key):null;
     const raw=old?.token||token();
     if(!old)run('INSERT INTO invites(hash,group_id,role,revoked,token,child_id) VALUES(?,?,?,0,?,?)',digest(raw),rows[0].group_id,'parent',raw,key);
     const inviteUrl=origin+'/?invite='+raw;
     return response(res,201,{url:inviteUrl,qrSvgDataUrl:encodeQrSvgDataUrl(inviteUrl),count:rows.length});
    }
    if(route==='/api/join-authenticated'&&req.method==='POST'){
     if(user.base_role==='coach')fail(403,'coach_cannot_join_as_member');
     const b=await body(req,32768);
     const rawTok=str(b?.token,120);
     const inv=get('SELECT i.*,g.name as group_name,g.owner_id FROM invites i JOIN groups g ON g.id=i.group_id WHERE i.hash=? AND i.revoked=0',digest(rawTok));
     if(!inv)fail(400,'invalid_invite');
     const isPartner=inv.role==='parent'&&String(inv.child_id||'').startsWith('partner:');
     if(!isPartner&&inv.child_id)fail(400,'invalid_invite');
     if(isPartner){
      const srcUid=String(inv.child_id).slice(8);
      const srcRows=all("SELECT * FROM memberships WHERE user_id=? AND role='parent'",srcUid);
      if(!srcRows.length)fail(400,'invalid_invite');
      if(srcUid!==user.id){
       for(const src of srcRows){
        let srcDetails={};try{srcDetails=JSON.parse(src.details||'{}')}catch{}
        const canonicalId=srcDetails.linkedFrom||src.id;
        const already=all("SELECT id,details FROM memberships WHERE user_id=? AND group_id=? AND role='parent'",user.id,src.group_id).some(r=>{try{const d=JSON.parse(r.details||'{}');return r.id===canonicalId||d.linkedFrom===canonicalId}catch{return false}});
        if(!already){
         run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),user.id,src.group_id,'parent',src.child,JSON.stringify({...srcDetails,linkedFrom:canonicalId}));
         broadcastToGroup(src.group_id,{kind:'member-join',groupId:src.group_id,actorId:user.id,ts:Date.now()});
        }
       }
      }
      return response(res,200,{ok:true,groupId:inv.group_id,groupName:inv.group_name});
     }
     if(inv.role==='parent'){
      const firstName=str(b?.childFirstName,100),lastName=str(b?.childLastName,100);
      if(!firstName||!lastName)fail(400,'child_name_required');
      const fullChild=[firstName,lastName].filter(Boolean).join(' ').trim();
      const normFull=fullChild.toLowerCase();
      const existingInGroup=all("SELECT id,child,details FROM memberships WHERE user_id=? AND group_id=? AND role='parent'",user.id,inv.group_id);
      const dupInGroup=existingInGroup.some(r=>{
       let d={};try{d=JSON.parse(r.details||'{}')}catch{}
       const ef=([d.firstName,d.lastName].filter(Boolean).join(' ').trim()||String(r.child||'').trim()).toLowerCase();
       return ef===normFull;
      });
      if(dupInGroup)return response(res,200,{ok:true,alreadyInGroup:true,groupId:inv.group_id,groupName:inv.group_name});
      let sameChildOf='';
      let birthDate='',shareBirthday=false;
      for(const prev of all("SELECT id,child,details FROM memberships WHERE user_id=? AND role='parent'",user.id)){
       let pd={};try{pd=JSON.parse(prev.details||'{}')}catch{}
       const pf=([pd.firstName,pd.lastName].filter(Boolean).join(' ').trim()||String(prev.child||'').trim()).toLowerCase();
       if(pf===normFull){
        sameChildOf=pd.sameChildOf||pd.linkedFrom||prev.id;
        birthDate=pd.birthDate||'';
        shareBirthday=Boolean(pd.shareBirthday);
        break;
       }
      }
      const rawChildBirth=str(b?.childBirthDate,10);
      if(rawChildBirth){
       if(computeAgeYears(rawChildBirth)===null)fail(400,'child_birthdate_required');
       birthDate=rawChildBirth;
      }else if(b?.enforceAgeGate===true&&!birthDate){
       fail(400,'child_birthdate_required');
      }
      const detObj={firstName,lastName,birthDate,shareBirthday};
      if(sameChildOf)detObj.sameChildOf=sameChildOf;
      run('INSERT INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),user.id,inv.group_id,'parent',fullChild,JSON.stringify(detObj));
      broadcastToGroup(inv.group_id,{kind:'member-join',groupId:inv.group_id,actorId:user.id,ts:Date.now()});
      return response(res,200,{ok:true,groupId:inv.group_id,groupName:inv.group_name});
     }
     const existingRoleRow=get('SELECT id FROM memberships WHERE user_id=? AND group_id=? AND role=?',user.id,inv.group_id,inv.role);
     if(existingRoleRow)return response(res,200,{ok:true,alreadyInGroup:true,groupId:inv.group_id,groupName:inv.group_name});
     if(inv.role==='assistant'){
      if(!isExistingAssistantOfOwner(db,inv.owner_id,user.id)){
       const q=getAdminQuotaStatus(db,inv.owner_id);
       if(q.coachesUsed>=q.maxCoaches)fail(403,'coach_limit_reached',{quota:q});
      }
     }
     run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),user.id,inv.group_id,inv.role,'','{}');
     broadcastToGroup(inv.group_id,{kind:'member-join',groupId:inv.group_id,actorId:user.id,ts:Date.now()});
     return response(res,200,{ok:true,groupId:inv.group_id,groupName:inv.group_name});
    }
    if(route==='/api/join'&&req.method==='POST'){
     const b=await body(req),invite=get('SELECT * FROM invites WHERE hash=? AND revoked=0',digest(str(b.token,100)));if(!invite)fail(400,'invalid_invite');
     if(invite.role==='assistant'){
      const gOwner=get('SELECT owner_id FROM groups WHERE id=?',invite.group_id)?.owner_id;
      if(gOwner&&!isExistingAssistantOfOwner(db,gOwner,user.id)){const q=getAdminQuotaStatus(db,gOwner);if(q.coachesUsed>=q.maxCoaches)fail(403,'coach_limit_reached',{quota:q})}
     }
     const child=invite.role==='parent'?str(b.child,100):'';if(invite.role==='parent'&&!child)fail(400,'child_required');run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child) VALUES(?,?,?,?,?)',id(),user.id,invite.group_id,invite.role,child);return response(res,200,{ok:true});
    }
    if(route==='/api/parent/children'&&req.method==='POST'){
     const b=await body(req,32768);
     const rawToken=str(b?.inviteToken,120);
     let targetGid=str(b?.groupId,150);
     let isPartnerLink=false,partnerSourceUid='';
     if(rawToken){
      const inv=get('SELECT * FROM invites WHERE hash=? AND revoked=0',digest(rawToken));
      if(!inv||inv.role!=='parent')fail(400,'invalid_invite');
      if(String(inv.child_id||'').startsWith('partner:')){
       isPartnerLink=true;
       partnerSourceUid=String(inv.child_id).slice(8);
      }else{
       targetGid=inv.group_id;
      }
     }
     if(isPartnerLink){
      const srcRows=all("SELECT * FROM memberships WHERE user_id=? AND role='parent'",partnerSourceUid);
      if(!srcRows.length)fail(400,'invalid_invite');
      if(partnerSourceUid!==user.id){
       for(const src of srcRows){
        let srcDetails={};try{srcDetails=JSON.parse(src.details||'{}')}catch{}
        const canonicalId=srcDetails.linkedFrom||src.id;
        const already=all("SELECT id,details FROM memberships WHERE user_id=? AND group_id=? AND role='parent'",user.id,src.group_id).some(r=>{try{const d=JSON.parse(r.details||'{}');return r.id===canonicalId||d.linkedFrom===canonicalId}catch{return false}});
        if(!already){
         run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),user.id,src.group_id,'parent',src.child,JSON.stringify({...srcDetails,linkedFrom:canonicalId}));
        }
       }
      }
      const state=getWorkspaceState(db,user);
      const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
      return response(res,200,{...state,appearance});
     }
     if(!targetGid||!get('SELECT id FROM groups WHERE id=?',targetGid))fail(400,'invalid');
     const existingParentRows=all("SELECT * FROM memberships WHERE user_id=? AND group_id=? AND role='parent'",user.id,targetGid);
     if(!rawToken&&!existingParentRows.length)fail(403,'forbidden');
     const firstName=str(b?.firstName,100),lastName=str(b?.lastName,100);
     if(!firstName||!lastName)fail(400,'name_required');
     const fullChild=[firstName,lastName].filter(Boolean).join(' ').trim();
     const normFull=fullChild.toLowerCase();
     const dup=existingParentRows.some(r=>{
      let d={};try{d=JSON.parse(r.details||'{}')}catch{}
      const existingFull=([d.firstName,d.lastName].filter(Boolean).join(' ').trim()||String(r.child||'').trim()).toLowerCase();
      return existingFull===normFull;
     });
     if(dup)fail(409,'duplicate_child');
     const rawBirth=str(b?.birthDate,20);
     if((b?.enforceAgeGate===true||rawBirth)&&computeAgeYears(rawBirth)===null)fail(400,'child_birthdate_required');
     const birthDate=/^\d{4}-\d{2}-\d{2}$/.test(rawBirth)?rawBirth:'';
     const shareBirthday=Boolean(b?.shareBirthday);
     const shareBirthdayGroup=Boolean(b?.shareBirthdayGroup);
     const color=str(b?.color,20);
     const newMid=id();
     const detJson=JSON.stringify({firstName,lastName,birthDate,shareBirthday,shareBirthdayGroup});
     const partnerUids=new Set();
     for(const myRow of existingParentRows){
      let md={};try{md=JSON.parse(myRow.details||'{}')}catch{}
      const myCanon=md.linkedFrom||myRow.id;
      for(const otherRow of all("SELECT id,user_id,details FROM memberships WHERE group_id=? AND role='parent' AND user_id!=?",targetGid,user.id)){
       let od={};try{od=JSON.parse(otherRow.details||'{}')}catch{}
       if(otherRow.id===myCanon||od.linkedFrom===myCanon||od.linkedFrom===myRow.id){
        partnerUids.add(otherRow.user_id);
       }
      }
     }
     db.exec('BEGIN IMMEDIATE');
     try{
      run('INSERT INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',newMid,user.id,targetGid,'parent',fullChild,detJson);
      for(const pUid of partnerUids){
       run('INSERT OR IGNORE INTO memberships(id,user_id,group_id,role,child,details) VALUES(?,?,?,?,?,?)',id(),pUid,targetGid,'parent',fullChild,JSON.stringify({firstName,lastName,birthDate,shareBirthday,shareBirthdayGroup,linkedFrom:newMid}));
      }
      if(/^#[0-9a-f]{6}$/i.test(color)){
       const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
       const prefs=rawPrefs?JSON.parse(rawPrefs):{};
       prefs.childColors={...(prefs.childColors||{}),['child-'+newMid]:color.toLowerCase()};
       prefs.selectedChildId='child-'+newMid;
       run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
      }
      db.exec('COMMIT');
     }catch(err){db.exec('ROLLBACK');throw err}
     broadcastToGroup(targetGid,{kind:'member-join',groupId:targetGid,actorId:user.id,ts:Date.now()});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,201,{...state,appearance,childId:'child-'+newMid});
    }
    if(route==='/api/events'&&req.method==='POST'){const b=await body(req),a=groupAccess(user,b.group);if(a.role!=='coach'&&!(a.role==='assistant'&&a.permissions.createEvents))fail(403,'forbidden');const e=eventFields(b),eid=id();run('INSERT INTO events(id,group_id,author_id,title,type,date,start,end,details) VALUES(?,?,?,?,?,?,?,?,?)',eid,b.group,user.id,e.title,e.type,e.date,e.start,e.end,JSON.stringify({customType:e.customType}));return response(res,201,{id:eid})}
    const eventMatch=route.match(/^\/api\/events\/([a-f0-9-]+)$/);
    if(eventMatch&&req.method==='PUT'){const e=get('SELECT * FROM events WHERE id=?',eventMatch[1]);if(!e)fail(404,'not_found');const a=groupAccess(user,e.group_id);if(a.role!=='coach'&&!(a.role==='assistant'&&(a.permissions.editAll||(a.permissions.editOwn&&own(e.author_id,user.id)))))fail(403,'forbidden');const next=eventFields(await body(req));let det={};try{det=JSON.parse(e.details||'{}')}catch{}det.customType=next.customType;run('UPDATE events SET title=?,type=?,date=?,start=?,end=?,details=? WHERE id=?',next.title,next.type,next.date,next.start,next.end,JSON.stringify(det),e.id);return response(res,200,{ok:true})}
    const permissionMatch=route.match(/^\/api\/members\/([a-f0-9-]+)$/);
    if(permissionMatch&&req.method==='PUT'){const m=get('SELECT * FROM memberships WHERE id=?',permissionMatch[1]);if(!m)fail(404,'not_found');const a=groupAccess(user,m.group_id);if(a.role!=='coach'||m.role!=='assistant')fail(403,'forbidden');const b=await body(req),permissions=Object.fromEntries(rights.map(k=>[k,b[k]===true]));run('UPDATE memberships SET permissions=? WHERE id=?',JSON.stringify(permissions),m.id);return response(res,200,{ok:true})}
    if(route==='/api/messages/read'&&req.method==='PUT'){
     const b=await body(req),gid=str(b.groupId,150),chatId=str(b.chatId,150);
     if(!gid)fail(400,'invalid');
     const a=groupAccess(user,gid);
     const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
     const prefs=rawPrefs?JSON.parse(rawPrefs):{};
     const readMap=prefs.chatReadAt&&typeof prefs.chatReadAt==='object'&&!Array.isArray(prefs.chatReadAt)?prefs.chatReadAt:{};
     const delMap=prefs.chatDeliveredAt&&typeof prefs.chatDeliveredAt==='object'&&!Array.isArray(prefs.chatDeliveredAt)?prefs.chatDeliveredAt:{};
     const nowMs=Date.now();
     readMap[gid]=Math.max(Number(readMap[gid]||0),nowMs);
     delMap[gid]=Math.max(Number(delMap[gid]||0),nowMs);
     if(chatId){
      readMap[chatId]=Math.max(Number(readMap[chatId]||0),nowMs);
      delMap[chatId]=Math.max(Number(delMap[chatId]||0),nowMs);
     }
     prefs.chatReadAt=readMap;
     prefs.chatDeliveredAt=delMap;
     run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
     void cloudSync.flush();
     let receiptTargets=[];
     if(chatId){
      const rRow=get("SELECT value FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",chatId,gid);
      if(rRow){
       let rv={};try{rv=JSON.parse(rRow.value||'{}')||{}}catch{}
       receiptTargets=filterOutBlockedRecipients(user.id,resolveChatRoomUserIds(db,gid,a.g?.owner_id,rv.memberSpecs,rv));
      }
     }else{
      receiptTargets=filterOutBlockedRecipients(user.id,push.getGroupMemberUserIds(gid));
     }
     const peerTargets=receiptTargets.filter(uid=>uid&&uid!==user.id);
     if(peerTargets.length){
      broadcastToUsers(peerTargets,{kind:'chat-receipt',groupId:gid,chatId:chatId||'',keys:[chatId||gid],deliveredAt:nowMs,readAt:nowMs,actorId:user.id,ts:nowMs});
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const groupChatsCreateMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/chats$/);
    if(groupChatsCreateMatch&&req.method==='POST'){
     const gid=groupChatsCreateMatch[1],a=groupAccess(user,gid);
     const lcSubchatPerms=getLinkedChildPermissions(db,user);
     if(lcSubchatPerms&&!lcSubchatPerms.allowChat)fail(403,'forbidden');
     const b=await body(req,32768);
     const isDirect=b?.isDirect===true;
     const autoTitle=b?.autoTitle===true||isDirect;
     const rawTitle=str(b?.title,100);
     if(!rawTitle&&!autoTitle)fail(400,'invalid');
     if(rawTitle)assertCleanChatText(db,rawTitle);
     const mySpecs=viewerOwnChatSpecs(db,gid,user);
     const myPrimarySpec=mySpecs[0]||('user:'+user.id);
     const cleanedChosen=sanitizeChatMemberSpecs(db,gid,a.g?.owner_id,b?.memberSpecs,{actorRole:a.role,includeOwner:a.role!=='coach'||isDirect});
     if((isDirect||a.role!=='coach')&&Array.isArray(b?.memberSpecs)&&b.memberSpecs.length>0&&cleanedChosen.filter(s=>!mySpecs.includes(s)).length===0){
      fail(403,'forbidden');
     }
     let memberSpecs=cleanedChosen;
     if(isDirect||a.role!=='coach'){
      if(!memberSpecs.includes(myPrimarySpec))memberSpecs=[myPrimarySpec,...memberSpecs];
     }
     if(isDirect){
      const peers=memberSpecs.filter(s=>!mySpecs.includes(s));
      if(peers.length!==1)fail(400,'invalid');
      const candPeerUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,peers,null);
      for(const pUid of candPeerUids){
       if(pUid&&pUid!==user.id&&isEitherUserBlocked(db,user.id,pUid))fail(403,'user_blocked');
      }
      const pairSet=new Set([myPrimarySpec,peers[0]]);
      for(const rRow of all("SELECT id,value FROM annotations WHERE group_id=? AND kind='chatroom'",gid)){
       let rv={};try{rv=JSON.parse(rRow.value||'{}')||{}}catch{}
       if(!rv.isDirect)continue;
       const cRow=rv.createdBy?get('SELECT id,email FROM users WHERE id=?',rv.createdBy):null;
       const cSpecs=cRow?viewerOwnChatSpecs(db,gid,cRow):[];
       const rSpecs=new Set([...(Array.isArray(rv.memberSpecs)?rv.memberSpecs:[]),...cSpecs]);
       if(rSpecs.size===pairSet.size&&[...pairSet].every(x=>rSpecs.has(x))){
        if(Array.isArray(rv.leftBy)&&rv.leftBy.includes(user.id)){
         rv.leftBy=rv.leftBy.filter(uid=>uid!==user.id);
         run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(rv),rRow.id);
         void cloudSync.flush();
        }
        const state=getWorkspaceState(db,user);
        const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
        return response(res,200,{...state,appearance,chatId:rRow.id});
       }
      }
     }
     const chatId='chat-'+id();
     const nowMs=Date.now(),nowIso=new Date(nowMs).toISOString();
     const val={title:rawTitle||'Диалог',memberSpecs,isDirect,autoTitle,createdBy:user.id,createdAt:nowIso,updatedAt:nowIso};
     run('INSERT INTO annotations VALUES(?,?,?,?,?)','chatroom',chatId,gid,user.id,JSON.stringify(val));
     void cloudSync.flush();
     const targetUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,memberSpecs,val);
     broadcastToUsers(targetUids,{kind:'chatroom',groupId:gid,chatId,actorId:user.id,ts:nowMs});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,201,{...state,appearance,chatId});
    }
    const groupChatsItemMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/chats\/([a-zA-Z0-9_-]{1,150})$/);
    if(groupChatsItemMatch&&(req.method==='PUT'||req.method==='DELETE')){
     const gid=groupChatsItemMatch[1],chatId=groupChatsItemMatch[2],a=groupAccess(user,gid);
     const row=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",chatId,gid);
     if(!row)fail(404,'not_found');
     let oldVal={};try{oldVal=JSON.parse(row.value||'{}')||{}}catch{}
     const isStaff=(a.role==='coach'||a.role==='assistant');
     const isCreator=oldVal.createdBy===user.id||(!oldVal.createdBy&&a.role==='coach');
     const inRoom=isUserInChatRoom(db,gid,a.g?.owner_id,oldVal,user);
     if(!inRoom&&!isCreator)fail(403,'forbidden');
     if(req.method==='DELETE'&&!isStaff&&!isCreator)fail(403,'forbidden');
     const oldUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,oldVal.memberSpecs,oldVal);
     const nowMs=Date.now(),nowIso=new Date(nowMs).toISOString();
     if(req.method==='PUT'){
      const b=await body(req,32768);
      if(!isStaff&&!isCreator&&!Array.isArray(b?.addSpecs))fail(403,'forbidden');
      const keepOld=Array.isArray(oldVal.memberSpecs)?oldVal.memberSpecs:[];
      const rawNextSpecs=Array.isArray(b?.addSpecs)?[...keepOld,...b.addSpecs]:b?.memberSpecs;
      const ownerSpec=a.g?.owner_id?('user:'+a.g.owner_id):'';
      const ownerWasInRoom=Boolean(ownerSpec&&(keepOld.includes(ownerSpec)||(Array.isArray(rawNextSpecs)&&rawNextSpecs.includes(ownerSpec))));
      let memberSpecs=sanitizeChatMemberSpecs(db,gid,a.g?.owner_id,rawNextSpecs,{actorRole:a.role,keepSpecs:keepOld,includeOwner:a.role!=='coach'||Boolean(oldVal.isDirect)||ownerWasInRoom});
      if(!isStaff){
       for(const ks of keepOld)if(!memberSpecs.includes(ks))memberSpecs.push(ks);
       if(Array.isArray(b?.addSpecs)&&b.addSpecs.length>0&&memberSpecs.length===keepOld.length)fail(403,'forbidden');
      }
      const addedOnlySpecs=memberSpecs.filter(s=>!keepOld.includes(s));
      const reAddedUids=addedOnlySpecs.length?new Set(resolveChatRoomUserIds(db,gid,a.g?.owner_id,addedOnlySpecs,null)):new Set();
      const cleanedLeftBy=(Array.isArray(oldVal.leftBy)?oldVal.leftBy:[]).filter(uid=>!reAddedUids.has(uid));
      const nextAutoTitle=b?.autoTitle!==undefined?Boolean(b.autoTitle):Boolean(oldVal.autoTitle&&(!b?.title||b.title===oldVal.title));
      const title=str(b?.title,100)||oldVal.title||'Диалог';
      if(b?.title)assertCleanChatText(db,b.title);
      const mySpecs=viewerOwnChatSpecs(db,gid,user);
      const peerCount=memberSpecs.filter(s=>!mySpecs.includes(s)).length;
      const stillDirect=Boolean(oldVal.isDirect)&&peerCount<=1&&memberSpecs.length<=2;
      const nextVal={...oldVal,leftBy:cleanedLeftBy,title,memberSpecs,isDirect:stillDirect,autoTitle:nextAutoTitle,updatedAt:nowIso};
      run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(nextVal),chatId);
      void cloudSync.flush();
      const newUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,memberSpecs,nextVal);
      broadcastToUsers([...new Set([...oldUids,...newUids])],{kind:'chatroom',groupId:gid,chatId,actorId:user.id,ts:nowMs});
      const state=getWorkspaceState(db,user);
      const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
      return response(res,200,{...state,appearance,chatId});
     }
     const purgeOrphanedMediaInTx=(targetGid,mediaIds)=>{
      const ids=[...new Set((mediaIds||[]).filter(Boolean))];
      if(!ids.length)return[];
      const stillReferenced=new Set();
      for(const rem of all("SELECT value FROM annotations WHERE group_id=? AND kind='message'",targetGid)){
       let rmv={};try{rmv=JSON.parse(rem.value||'{}')||{}}catch{}
       if(rmv.mediaId)stillReferenced.add(rmv.mediaId);
      }
      const outStorage=[];
      for(const mediaId of ids){
       if(stillReferenced.has(mediaId))continue;
       const gm=get('SELECT id,storage_name FROM group_media WHERE id=? AND group_id=?',mediaId,targetGid);
       if(gm){
        run('DELETE FROM group_media WHERE id=?',gm.id);
        if(gm.storage_name)outStorage.push(gm.storage_name);
       }
      }
      return outStorage;
     };
     let deletedMediaFiles=[];
     db.exec('BEGIN IMMEDIATE');
     try{
      run('DELETE FROM user_photos WHERE photo_key=?','chatphoto-'+chatId);
      run('DELETE FROM annotations WHERE id=?',chatId);
      const candMedia=[];
      for(const mRow of all("SELECT id,value FROM annotations WHERE group_id=? AND kind='message'",gid)){
       let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
       if(mv.chatId===chatId){
        run('DELETE FROM annotations WHERE id=?',mRow.id);
        if(mv.mediaId)candMedia.push(mv.mediaId);
       }
      }
      deletedMediaFiles=purgeOrphanedMediaInTx(gid,candMedia);
      db.exec('COMMIT');
     }catch(err){db.exec('ROLLBACK');throw err}
     for(const sn of deletedMediaFiles){try{unlinkSync(path.join(mediaDir,path.basename(sn)))}catch{}}
     if(deletedMediaFiles.length)void cloudSync.deleteMedia(deletedMediaFiles);
     void cloudSync.flush();
     broadcastToUsers(oldUids,{kind:'chatroom-delete',groupId:gid,chatId,actorId:user.id,ts:nowMs});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const groupNoticesCreateMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/notices$/);
    if(groupNoticesCreateMatch&&req.method==='POST'){
     const gid=groupNoticesCreateMatch[1],a=groupAccess(user,gid);
     if(a.role!=='coach'&&a.role!=='assistant')fail(403,'forbidden');
     const b=await body(req,32768);
     const title=str(b?.title,160),noticeText=str(b?.text,4000);
     if(!title&&!noticeText)fail(400,'invalid');
     assertCleanChatText(db,title,noticeText);
     const audiences=normalizeNoticeAudiences(b?.audiences);
     const nid='notice-'+id();
     const nowMs=Date.now(),nowIso=new Date(nowMs).toISOString();
     const senderLang=normalizeAppLang(b?.lang||req.headers['x-app-lang'],'')||getUserAppLang(user.id);
     const storedVal={title:title?encryptStoredText(db,title):'',text:noticeText?encryptStoredText(db,noticeText):'',audiences,author:user.name,from:user.name,createdAt:nowIso,date:nowIso};
     if(senderLang)storedVal.lang=senderLang;
     run('INSERT INTO annotations VALUES(?,?,?,?,?)','notice',nid,gid,user.id,JSON.stringify(storedVal));
     void cloudSync.flush();
     const liveVal={title,text:noticeText,audiences,author:user.name,from:user.name,createdAt:nowIso,date:nowIso,...(senderLang?{lang:senderLang}:{})};
     const targetUids=resolveNoticeTargetUserIds(db,gid,a.g?.owner_id,audiences);
     broadcastToUsers(targetUids,{kind:'notice',groupId:gid,groupName:a.g?.name||'',noticeId:nid,actorId:user.id,actorLang:senderLang,ts:nowMs,notice:{...liveVal,id:nid,group:gid,authorId:user.id}});
     const pushTargets=targetUids.filter(uid=>uid&&uid!==user.id);
     if(pushTargets.length){
      const gName=a.g?.name||'';
      push.sendToUsers(pushTargets,async(lang,_sub,autoTr)=>{
       const [trT,trB]=autoTr?await Promise.all([
        title?translateText(db,title,lang,{sourceLang:senderLang}):'',
        noticeText?translateText(db,noticeText,lang,{sourceLang:senderLang}):''
       ]):[title,noticeText];
       return{title:'📢 '+(trT||pushText(lang,'newNotice'))+(gName?' · '+gName:''),body:trB||trT,url:'/app/?ntf='+encodeURIComponent(`ntc|${nid}|${gid}`),ntf:`ntc|${nid}|${gid}`,tag:'ntc-'+nid};
      }).catch(()=>{});
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,201,{...state,appearance,noticeId:nid});
    }
    const groupNoticesDeleteMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/notices\/([a-zA-Z0-9_-]{1,150})$/);
    if(groupNoticesDeleteMatch&&req.method==='DELETE'){
     const gid=groupNoticesDeleteMatch[1],nid=groupNoticesDeleteMatch[2],a=groupAccess(user,gid);
     if(a.role!=='coach'&&a.role!=='assistant')fail(403,'forbidden');
     const row=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='notice'",nid,gid);
     if(!row)fail(404,'not_found');
     if(a.role==='assistant'&&row.author_id!==user.id)fail(403,'forbidden');
     run('DELETE FROM annotations WHERE id=?',nid);
     broadcastToGroup(gid,{kind:'notice-delete',groupId:gid,noticeId:nid,actorId:user.id,ts:Date.now()});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const chatsLeaveMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/chats\/leave$/);
    if(chatsLeaveMatch&&req.method==='POST'){
     const gid=chatsLeaveMatch[1],a=groupAccess(user,gid);
     const b=await body(req,32768);
     const rawIds=Array.isArray(b?.chatIds)?b.chatIds:[];
     const chatIds=[...new Set(rawIds.map(x=>str(x,150)).filter(Boolean))].slice(0,100);
     if(!chatIds.length)fail(400,'invalid');
     const mySpecs=new Set(viewerOwnChatSpecs(db,gid,user));
     const nowMs=Date.now(),nowIso=new Date(nowMs).toISOString();
     const notifyUids=new Set([user.id]);
     const deletedLeaveFiles=[];
     db.exec('BEGIN IMMEDIATE');
     try{
      const candLeaveMedia=[];
      for(const cid of chatIds){
       const row=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",cid,gid);
       if(!row)continue;
       let rv={};try{rv=JSON.parse(row.value||'{}')||{}}catch{}
       if(!isUserInChatRoom(db,gid,a.g?.owner_id,rv,user))continue;
       const leftBy=Array.isArray(rv.leftBy)?[...rv.leftBy]:[];
       if(!leftBy.includes(user.id))leftBy.push(user.id);
       const nextSpecs=rv.isDirect?(Array.isArray(rv.memberSpecs)?rv.memberSpecs:[]):(Array.isArray(rv.memberSpecs)?rv.memberSpecs:[]).filter(s=>!mySpecs.has(s));
       const nextVal={...rv,leftBy,memberSpecs:nextSpecs,updatedAt:nowIso};
       const remaining=resolveChatRoomUserIds(db,gid,a.g?.owner_id,nextSpecs,nextVal);
       if(!remaining.length){
        run('DELETE FROM user_photos WHERE photo_key=?','chatphoto-'+cid);
        run('DELETE FROM annotations WHERE id=?',cid);
        for(const mRow of all("SELECT id,value FROM annotations WHERE group_id=? AND kind='message'",gid)){
         let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
         if(mv.chatId===cid){
          run('DELETE FROM annotations WHERE id=?',mRow.id);
          if(mv.mediaId)candLeaveMedia.push(mv.mediaId);
         }
        }
       }else{
        run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(nextVal),cid);
        for(const uid of remaining)notifyUids.add(uid);
       }
      }
      if(candLeaveMedia.length){
       const stillRef=new Set();
       for(const rem of all("SELECT value FROM annotations WHERE group_id=? AND kind='message'",gid)){
        let rmv={};try{rmv=JSON.parse(rem.value||'{}')||{}}catch{}
        if(rmv.mediaId)stillRef.add(rmv.mediaId);
       }
       for(const mid of [...new Set(candLeaveMedia)]){
        if(stillRef.has(mid))continue;
        const gm=get('SELECT id,storage_name FROM group_media WHERE id=? AND group_id=?',mid,gid);
        if(gm){run('DELETE FROM group_media WHERE id=?',gm.id);if(gm.storage_name)deletedLeaveFiles.push(gm.storage_name)}
       }
      }
      db.exec('COMMIT');
     }catch(err){db.exec('ROLLBACK');throw err}
     for(const sn of deletedLeaveFiles){try{unlinkSync(path.join(mediaDir,path.basename(sn)))}catch{}}
     if(deletedLeaveFiles.length)void cloudSync.deleteMedia(deletedLeaveFiles);
     void cloudSync.flush();
     broadcastToUsers([...notifyUids],{kind:'chatroom-leave',groupId:gid,actorId:user.id,ts:nowMs});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const groupPollsCreateMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/polls$/);
    if(groupPollsCreateMatch&&req.method==='POST'){
     const gid=groupPollsCreateMatch[1],a=groupAccess(user,gid);
     let rawPol={};try{rawPol=JSON.parse(a.g?.chat_policy||'{}')||{}}catch{}
     const caps=effectiveChatCaps(normalizeChatPolicy(rawPol),a.role,user.id);
     if(!caps.chat)fail(403,'forbidden');
     const lcChatPerms=getLinkedChildPermissions(db,user);
     if(lcChatPerms&&!lcChatPerms.allowChat)fail(403,'forbidden');
     const b=await body(req,65536);
     const chatId=str(b?.chatId,150);
     let roomVal=null;
     if(chatId){
      const roomRow=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",chatId,gid);
      if(!roomRow)fail(404,'not_found');
      try{roomVal=JSON.parse(roomRow.value||'{}')||{}}catch{roomVal={}}
      if(!isUserInChatRoom(db,gid,a.g?.owner_id,roomVal,user))fail(403,'forbidden');
     }
     const question=str(b?.question,300);
     if(!question)fail(400,'invalid_question');
     const rawOptions=Array.isArray(b?.options)?b.options:[];
     const cleanOpts=rawOptions.map(o=>str(typeof o==='string'?o:o?.text,100)).filter(Boolean).slice(0,200);
     if(cleanOpts.length<2)fail(400,'invalid_options');
     assertCleanChatText(db,question,cleanOpts);
     const nowMs=Date.now(),nowIso=new Date(nowMs).toISOString();
     const dl=parsePollDeadlineInput(b,nowMs,true);
     const senderLang=normalizeAppLang(b?.lang||req.headers['x-app-lang'],'')||getUserAppLang(user.id);
     const pollId='poll-'+id();
     const rawPoll={
      question,
      multi:b?.multi===true,
      hasDeadline:dl.hasDeadline,
      deadlineDate:dl.deadlineDate,
      deadlineTime:dl.deadlineTime,
      deadlineMs:dl.deadlineMs,
      dailyRemind:b?.dailyRemind===true,
      closedManual:false,
      edited:false,
      createdDay:formatLocalDayKey(nowMs),
      voterNames:{},
      options:cleanOpts.map((txt,idx)=>({id:'opt-'+(idx+1)+'-'+id().slice(0,8),text:txt,voterIds:[]}))
     };
     const summaryText='📊 '+question;
     db.exec('BEGIN IMMEDIATE');
     try{
      const val={title:'',text:encryptStoredText(db,summaryText),pollEnc:encryptStoredText(db,JSON.stringify(rawPoll)),author:user.name,from:user.name,createdAt:nowIso,date:nowIso};
      if(senderLang)val.lang=senderLang;
      if(chatId)val.chatId=chatId;
      run('INSERT INTO annotations VALUES(?,?,?,?,?)','message',pollId,gid,user.id,JSON.stringify(val));
      if(chatId&&roomVal){
       roomVal=rescueOrphanedChatRoomOnSend(gid,a.g?.owner_id,chatId,roomVal,user,nowIso);
      }
      const rawPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
      const prefs=rawPrefs?JSON.parse(rawPrefs):{};
      const readMap=prefs.chatReadAt&&typeof prefs.chatReadAt==='object'&&!Array.isArray(prefs.chatReadAt)?prefs.chatReadAt:{};
      readMap[gid]=Math.max(Number(readMap[gid]||0),nowMs);
      if(chatId)readMap[chatId]=Math.max(Number(readMap[chatId]||0),nowMs);
      prefs.chatReadAt=readMap;
      run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
      db.exec('COMMIT');
     }catch(err){db.exec('ROLLBACK');throw err}
     const gName=a.g?.name||'';
     const pollReceiptKey=chatId||gid;
     const fullCands=buildGroupChatCandidates(db,gid,a.g?.owner_id,{includeOwner:true});
     const hydrated=hydratePollObject(db,rawPoll,fullCands,nowMs);
     const liveMsg={id:pollId,group:gid,chatId:chatId||'',title:'',text:summaryText,poll:hydrated,author:user.name,from:user.name,authorId:user.id,createdAt:nowIso,date:nowIso,lang:senderLang};
     if(chatId&&roomVal){
      const targetUids=filterOutBlockedRecipients(user.id,resolveChatRoomUserIds(db,gid,a.g?.owner_id,roomVal.memberSpecs,roomVal));
      const onlinePeers=targetUids.filter(uid=>uid&&uid!==user.id&&[...sseClients].some(c=>c.userId===uid));
      if(onlinePeers.length)markUsersChatDelivered(onlinePeers,pollReceiptKey,nowMs);
      broadcastToUsers(targetUids,{kind:'message',groupId:gid,groupName:gName,chatId,chatTitle:roomVal.title||'',msgId:pollId,actorId:user.id,actorLang:senderLang,ts:nowMs,msg:liveMsg});
      const pushTargets=targetUids.filter(uid=>uid&&uid!==user.id);
      if(pushTargets.length){
       const roomLabel=roomVal.title?roomVal.title+(gName?' · '+gName:''):(gName||'');
       push.sendToUsers(pushTargets,lang=>({title:'📊 '+pushText(lang,'newPollTitle')+(roomLabel?' · '+roomLabel:''),body:`${user.name}: ${question}`,url:'/app/?ntf='+encodeURIComponent('msg|'+pollId+'|'+gid+'|'+chatId),ntf:'msg|'+pollId+'|'+gid+'|'+chatId,tag:'msg-'+pollId})).then(pRes=>{
        if(pRes?.deliveredUserIds?.length){
         const dNow=Math.max(Date.now(),nowMs);
         if(markUsersChatDelivered(pRes.deliveredUserIds,pollReceiptKey,dNow).length){
          void cloudSync.flush();
          broadcastToUsers([user.id],{kind:'chat-receipt',groupId:gid,chatId,keys:[pollReceiptKey],deliveredAt:dNow,readAt:0,actorId:pRes.deliveredUserIds[0],ts:dNow});
         }
        }
       }).catch(()=>{});
      }
     }else{
      const grpUids=filterOutBlockedRecipients(user.id,push.getGroupMemberUserIds(gid));
      const onlinePeers=grpUids.filter(uid=>uid&&uid!==user.id&&[...sseClients].some(c=>c.userId===uid));
      if(onlinePeers.length)markUsersChatDelivered(onlinePeers,pollReceiptKey,nowMs);
      broadcastToGroup(gid,{kind:'message',groupId:gid,groupName:gName,chatId:'',chatTitle:'',msgId:pollId,actorId:user.id,actorLang:senderLang,ts:nowMs,msg:liveMsg});
      push.notifyGroup(gid,user.id,lang=>({title:'📊 '+pushText(lang,'newPollTitle')+(gName?' · '+gName:''),body:`${user.name}: ${question}`,url:'/app/?ntf='+encodeURIComponent('msg|'+pollId+'|'+gid+'|'),ntf:'msg|'+pollId+'|'+gid+'|',tag:'msg-'+pollId})).then(pRes=>{
       if(pRes?.deliveredUserIds?.length){
        const dNow=Math.max(Date.now(),nowMs);
        if(markUsersChatDelivered(pRes.deliveredUserIds,pollReceiptKey,dNow).length){
         void cloudSync.flush();
         broadcastToUsers([user.id],{kind:'chat-receipt',groupId:gid,chatId:'',keys:[pollReceiptKey],deliveredAt:dNow,readAt:0,actorId:pRes.deliveredUserIds[0],ts:dNow});
        }
       }
      }).catch(()=>{});
     }
     void cloudSync.flush();
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,201,{...state,appearance,pollId,msg:liveMsg});
    }
    const groupPollsItemMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/polls\/([a-zA-Z0-9_-]{1,150})$/);
    if(groupPollsItemMatch&&req.method==='PUT'){
     const gid=groupPollsItemMatch[1],pollId=groupPollsItemMatch[2],a=groupAccess(user,gid);
     const row=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='message'",pollId,gid);
     if(!row)fail(404,'not_found');
     if(row.author_id!==user.id)fail(403,'forbidden');
     let mv={};try{mv=JSON.parse(row.value||'{}')||{}}catch{}
     if(!mv.pollEnc)fail(400,'not_poll');
     let rawPoll=null;try{rawPoll=JSON.parse(decryptStoredText(db,mv.pollEnc)||'null')}catch{}
     if(!rawPoll||!Array.isArray(rawPoll.options))fail(400,'not_poll');
     const nowMs=Date.now();
     const alreadyClosed=Boolean(rawPoll.closedManual||(rawPoll.hasDeadline&&Number(rawPoll.deadlineMs)>0&&nowMs>=Number(rawPoll.deadlineMs)));
     const b=await body(req,65536);
     if(b?.closeNow===true){
      rawPoll.closedManual=true;
     }else{
      if(alreadyClosed)fail(409,'poll_closed');
      const question=str(b?.question,300);
      if(!question)fail(400,'invalid_question');
      const oldById=new Map(rawPoll.options.map(o=>[String(o.id),o]));
      const incomingOpts=Array.isArray(b?.options)?b.options:[];
      const nextOpts=[];
      const usedIds=new Set();
      for(const item of incomingOpts.slice(0,200)){
       const txt=str(typeof item==='string'?item:item?.text,100);
       if(!txt)continue;
       const reqId=typeof item==='object'&&item?.id?str(String(item.id),120):'';
       if(reqId&&oldById.has(reqId)&&!usedIds.has(reqId)){
        usedIds.add(reqId);
        const prev=oldById.get(reqId);
        nextOpts.push({id:reqId,text:txt,voterIds:Array.isArray(prev.voterIds)?[...prev.voterIds]:[]});
       }else{
        const freshId='opt-'+(nextOpts.length+1)+'-'+id().slice(0,8);
        usedIds.add(freshId);
        nextOpts.push({id:freshId,text:txt,voterIds:[]});
       }
      }
      if(nextOpts.length<2)fail(400,'invalid_options');
      assertCleanChatText(db,question,nextOpts.map(o=>o.text));
      const nextMulti=b?.multi===true;
      if(!nextMulti){
       const seenVoters=new Set();
       for(const o of nextOpts){
        o.voterIds=(o.voterIds||[]).filter(uid=>{if(seenVoters.has(uid))return false;seenVoters.add(uid);return true});
       }
      }
      const dl=parsePollDeadlineInput(b,nowMs,false);
      if(dl.hasDeadline&&dl.deadlineMs<=nowMs)fail(400,'deadline_past');
      rawPoll.question=question;
      rawPoll.options=nextOpts;
      rawPoll.multi=nextMulti;
      rawPoll.hasDeadline=dl.hasDeadline;
      rawPoll.deadlineDate=dl.deadlineDate;
      rawPoll.deadlineTime=dl.deadlineTime;
      rawPoll.deadlineMs=dl.deadlineMs;
      rawPoll.dailyRemind=b?.dailyRemind===true;
      rawPoll.edited=true;
     }
     const summaryText='📊 '+rawPoll.question;
     const nextMv={...mv,text:encryptStoredText(db,summaryText),pollEnc:encryptStoredText(db,JSON.stringify(rawPoll))};
     run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(nextMv),pollId);
     const fullCands=buildGroupChatCandidates(db,gid,a.g?.owner_id,{includeOwner:true});
     const hydrated=hydratePollObject(db,rawPoll,fullCands,nowMs);
     const {pollEnc:_pe,...publicMv}=nextMv;
     const liveMsg={...publicMv,title:decryptStoredText(db,nextMv.title),text:summaryText,poll:hydrated,id:pollId,group:gid,authorId:row.author_id};
     if(mv.chatId){
      const rRow=get("SELECT value FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",mv.chatId,gid);
      let rv={};try{rv=JSON.parse(rRow?.value||'{}')||{}}catch{}
      const targetUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,rv.memberSpecs,rv);
      broadcastToUsers(targetUids,{kind:'poll-update',groupId:gid,groupName:a.g?.name||'',chatId:mv.chatId,msgId:pollId,actorId:user.id,ts:nowMs,msg:liveMsg});
     }else{
      broadcastToGroup(gid,{kind:'poll-update',groupId:gid,groupName:a.g?.name||'',chatId:'',msgId:pollId,actorId:user.id,ts:nowMs,msg:liveMsg});
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance,pollId,msg:liveMsg});
    }
    const groupPollsVoteMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/polls\/([a-zA-Z0-9_-]{1,150})\/vote$/);
    if(groupPollsVoteMatch&&req.method==='POST'){
     const gid=groupPollsVoteMatch[1],pollId=groupPollsVoteMatch[2],a=groupAccess(user,gid);
     let rawPol={};try{rawPol=JSON.parse(a.g?.chat_policy||'{}')||{}}catch{}
     const caps=effectiveChatCaps(normalizeChatPolicy(rawPol),a.role,user.id);
     if(!caps.chat)fail(403,'forbidden');
     const lcChatPerms=getLinkedChildPermissions(db,user);
     if(lcChatPerms&&!lcChatPerms.allowChat)fail(403,'forbidden');
     const row=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='message'",pollId,gid);
     if(!row)fail(404,'not_found');
     let mv={};try{mv=JSON.parse(row.value||'{}')||{}}catch{}
     if(!mv.pollEnc)fail(400,'not_poll');
     let roomVal=null;
     if(mv.chatId){
      const rRow=get("SELECT value FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",mv.chatId,gid);
      if(!rRow)fail(404,'not_found');
      try{roomVal=JSON.parse(rRow.value||'{}')||{}}catch{roomVal={}}
      if(!isUserInChatRoom(db,gid,a.g?.owner_id,roomVal,user))fail(403,'forbidden');
     }
     const b=await body(req,16384);
     const optionId=str(String(b?.optionId||''),120);
     if(!optionId)fail(400,'invalid_option');
     const nowMs=Date.now();
     let rawPoll=null;
     db.exec('BEGIN IMMEDIATE');
     try{
      const freshRow=get("SELECT value FROM annotations WHERE id=? AND group_id=? AND kind='message'",pollId,gid);
      mv=JSON.parse(freshRow?.value||'{}')||{};
      rawPoll=JSON.parse(decryptStoredText(db,mv.pollEnc)||'null');
      if(!rawPoll||!Array.isArray(rawPoll.options))fail(400,'not_poll');
      if(rawPoll.closedManual||(rawPoll.hasDeadline&&Number(rawPoll.deadlineMs)>0&&nowMs>=Number(rawPoll.deadlineMs))){
       fail(409,'poll_closed');
      }
      const targetOpt=rawPoll.options.find(o=>String(o.id)===optionId);
      if(!targetOpt)fail(400,'invalid_option');
      const curIds=Array.isArray(targetOpt.voterIds)?targetOpt.voterIds:[];
      const hadVote=curIds.includes(user.id);
      if(hadVote){
       targetOpt.voterIds=curIds.filter(uid=>uid!==user.id);
      }else{
       if(!rawPoll.multi){
        for(const o of rawPoll.options){
         o.voterIds=(Array.isArray(o.voterIds)?o.voterIds:[]).filter(uid=>uid!==user.id);
        }
       }
       targetOpt.voterIds=[...(Array.isArray(targetOpt.voterIds)?targetOpt.voterIds:[]),user.id];
       if(!rawPoll.voterNames||typeof rawPoll.voterNames!=='object')rawPoll.voterNames={};
       rawPoll.voterNames[user.id]=user.name;
      }
      const nextMv={...mv,pollEnc:encryptStoredText(db,JSON.stringify(rawPoll))};
      run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(nextMv),pollId);
      mv=nextMv;
      db.exec('COMMIT');
     }catch(err){db.exec('ROLLBACK');throw err}
     const fullCands=buildGroupChatCandidates(db,gid,a.g?.owner_id,{includeOwner:true});
     const hydrated=hydratePollObject(db,rawPoll,fullCands,nowMs);
     const {pollEnc:_pe,...publicMv}=mv;
     const summaryText=decryptStoredText(db,mv.text);
     const liveMsg={...publicMv,title:decryptStoredText(db,mv.title),text:summaryText,poll:hydrated,id:pollId,group:gid,authorId:row.author_id};
     if(mv.chatId&&roomVal){
      const targetUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,roomVal.memberSpecs,roomVal);
      broadcastToUsers(targetUids,{kind:'poll-update',groupId:gid,groupName:a.g?.name||'',chatId:mv.chatId,msgId:pollId,actorId:user.id,ts:nowMs,msg:liveMsg});
     }else{
      broadcastToGroup(gid,{kind:'poll-update',groupId:gid,groupName:a.g?.name||'',chatId:'',msgId:pollId,actorId:user.id,ts:nowMs,msg:liveMsg});
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{ok:true,msg:liveMsg,...state,appearance});
    }
    const chatPinMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/chats\/([a-zA-Z0-9_-]{1,150})\/pin$/);
    if(chatPinMatch&&req.method==='POST'){
     const gid=chatPinMatch[1],chatId=chatPinMatch[2],a=groupAccess(user,gid);
     const lcPinPerms=getLinkedChildPermissions(db,user);
     if(lcPinPerms&&!lcPinPerms.allowChat)fail(403,'forbidden');
     const row=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",chatId,gid);
     if(!row)fail(404,'not_found');
     let oldVal={};try{oldVal=JSON.parse(row.value||'{}')||{}}catch{}
     const isStaff=(a.role==='coach'||a.role==='assistant');
     const isCreator=oldVal.createdBy===user.id||(!oldVal.createdBy&&a.role==='coach');
     if(!isStaff&&!isCreator)fail(403,'forbidden');
     if(!isUserInChatRoom(db,gid,a.g?.owner_id,oldVal,user)&&!isCreator&&!isStaff)fail(403,'forbidden');
     const b=await body(req,8192);
     const mid=str(b?.messageId,150);
     if(mid){
      const mRow=get("SELECT id,value FROM annotations WHERE id=? AND group_id=? AND kind='message'",mid,gid);
      if(!mRow)fail(404,'not_found');
      let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
      if((mv.chatId||'')!==chatId)fail(400,'invalid');
     }
     const nowMs=Date.now(),nowIso=new Date(nowMs).toISOString();
     const nextVal={...oldVal,pinnedMessageId:mid||'',pinnedAt:mid?nowIso:'',pinnedBy:mid?user.id:'',updatedAt:nowIso};
     run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(nextVal),chatId);
     const targetUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,nextVal.memberSpecs,nextVal);
     broadcastToUsers(targetUids,{kind:'chat-pin',groupId:gid,chatId,pinnedMessageId:nextVal.pinnedMessageId,actorId:user.id,ts:nowMs});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance,chatId,pinnedMessageId:nextVal.pinnedMessageId});
    }
    const msgReactMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/messages\/([a-zA-Z0-9_-]{1,150})\/react$/);
    if(msgReactMatch&&req.method==='POST'){
     const gid=msgReactMatch[1],mid=msgReactMatch[2],a=groupAccess(user,gid);
     const lcReactPerms=getLinkedChildPermissions(db,user);
     if(lcReactPerms&&!lcReactPerms.allowChat)fail(403,'forbidden');
     const b=await body(req,4096);
     const emoji=str(b?.emoji,24);
     if(!ALLOWED_CHAT_REACTION_EMOJIS.has(emoji))fail(400,'invalid');
     let finalReactions={},msgChatId='',roomVal=null;
     db.exec('BEGIN IMMEDIATE');
     try{
      const mRow=get("SELECT id,value FROM annotations WHERE id=? AND group_id=? AND kind='message'",mid,gid);
      if(!mRow)fail(404,'not_found');
      let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
      if(Array.isArray(mv.deletedFor)&&mv.deletedFor.includes(user.id))fail(404,'not_found');
      msgChatId=mv.chatId||'';
      if(msgChatId){
       const rRow=get("SELECT value FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",msgChatId,gid);
       if(!rRow)fail(404,'not_found');
       try{roomVal=JSON.parse(rRow.value||'{}')||{}}catch{roomVal={}}
       if(!isUserInChatRoom(db,gid,a.g?.owner_id,roomVal,user))fail(403,'forbidden');
       assertDirectRoomNotBlocked(gid,a.g?.owner_id,roomVal,user.id);
      }
      const reactions=(mv.reactions&&typeof mv.reactions==='object'&&!Array.isArray(mv.reactions))?{...mv.reactions}:{};
      const curList=Array.isArray(reactions[emoji])?reactions[emoji].filter(x=>typeof x==='string'&&x):[];
      if(curList.includes(user.id)){
       const nextList=curList.filter(uid=>uid!==user.id);
       if(nextList.length)reactions[emoji]=nextList;
       else delete reactions[emoji];
      }else{
       reactions[emoji]=[...curList,user.id];
      }
      mv.reactions=reactions;
      finalReactions=reactions;
      run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(mv),mid);
      db.exec('COMMIT');
     }catch(err){db.exec('ROLLBACK');throw err}
     void cloudSync.flush();
     const nowMs=Date.now();
     if(msgChatId&&roomVal){
      const targetUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,roomVal.memberSpecs,roomVal);
      broadcastToUsers(targetUids,{kind:'msg-react',groupId:gid,chatId:msgChatId,msgId:mid,reactions:finalReactions,actorId:user.id,ts:nowMs});
     }else{
      broadcastToGroup(gid,{kind:'msg-react',groupId:gid,chatId:'',msgId:mid,reactions:finalReactions,actorId:user.id,ts:nowMs});
     }
     return response(res,200,{ok:true,msgId:mid,reactions:finalReactions});
    }
    const msgsDeleteMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/messages\/delete$/);
    if(msgsDeleteMatch&&req.method==='POST'){
     const gid=msgsDeleteMatch[1],a=groupAccess(user,gid);
     const b=await body(req,32768);
     const mode=b?.mode==='everyone'?'everyone':'me';
     const rawIds=Array.isArray(b?.messageIds)?b.messageIds:[];
     const messageIds=[...new Set(rawIds.map(x=>str(x,150)).filter(Boolean))].slice(0,200);
     if(!messageIds.length)fail(400,'invalid');
     const targetRows=[];
     for(const mid of messageIds){
      const mRow=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='message'",mid,gid);
      if(!mRow)continue;
      if(mode==='everyone'&&mRow.author_id!==user.id&&a.role!=='coach')fail(403,'forbidden');
      targetRows.push(mRow);
     }
     const notifyUids=new Set([user.id]);
     const deletedStorageFiles=[];
     db.exec('BEGIN IMMEDIATE');
     try{
      const candPurgeMedia=[];
      for(const mRow of targetRows){
       let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
       let roomUids=[];
       if(mv.chatId){
        const rRow=get("SELECT value FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",mv.chatId,gid);
        if(rRow){
         let rv={};try{rv=JSON.parse(rRow.value||'{}')||{}}catch{}
         roomUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,rv.memberSpecs,rv);
        }
       }else{
        roomUids=push.getGroupMemberUserIds(gid);
       }
       if(mode==='everyone'){
        run('DELETE FROM annotations WHERE id=?',mRow.id);
        if(mv.chatId){
         const pinRow=get("SELECT id,value FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",mv.chatId,gid);
         if(pinRow){
          let prv={};try{prv=JSON.parse(pinRow.value||'{}')||{}}catch{}
          if(prv.pinnedMessageId===mRow.id){
           prv.pinnedMessageId='';prv.pinnedAt='';prv.pinnedBy='';
           run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(prv),pinRow.id);
          }
         }
        }
        if(mv.mediaId)candPurgeMedia.push(mv.mediaId);
        for(const uid of roomUids)notifyUids.add(uid);
       }else{
        const deletedFor=Array.isArray(mv.deletedFor)?[...mv.deletedFor]:[];
        if(!deletedFor.includes(user.id))deletedFor.push(user.id);
        if(roomUids.length>0&&roomUids.every(uid=>deletedFor.includes(uid))){
         run('DELETE FROM annotations WHERE id=?',mRow.id);
         if(mv.mediaId)candPurgeMedia.push(mv.mediaId);
        }else{
         run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify({...mv,deletedFor}),mRow.id);
        }
       }
      }
      if(candPurgeMedia.length){
       const stillRef=new Set();
       for(const rem of all("SELECT value FROM annotations WHERE group_id=? AND kind='message'",gid)){
        let rmv={};try{rmv=JSON.parse(rem.value||'{}')||{}}catch{}
        if(rmv.mediaId)stillRef.add(rmv.mediaId);
       }
       for(const mid of [...new Set(candPurgeMedia)]){
        if(stillRef.has(mid))continue;
        const gm=get('SELECT id,storage_name FROM group_media WHERE id=? AND group_id=?',mid,gid);
        if(gm){
         run('DELETE FROM group_media WHERE id=?',gm.id);
         if(gm.storage_name)deletedStorageFiles.push(gm.storage_name);
        }
       }
      }
      db.exec('COMMIT');
     }catch(err){db.exec('ROLLBACK');throw err}
     for(const sn of deletedStorageFiles){try{unlinkSync(path.join(mediaDir,path.basename(sn)))}catch{}}
     if(deletedStorageFiles.length)void cloudSync.deleteMedia(deletedStorageFiles);
     void cloudSync.flush();
     broadcastToUsers([...notifyUids],{kind:'message-delete',groupId:gid,mode,actorId:user.id,ts:Date.now()});
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,200,{...state,appearance});
    }
    const groupMediaPostMatch=route.match(/^\/api\/groups\/([a-zA-Z0-9_-]{1,150})\/media$/);
    if(groupMediaPostMatch&&req.method==='POST'){
     const gid=groupMediaPostMatch[1],a=groupAccess(user,gid);
     const lcMediaPerms=getLinkedChildPermissions(db,user);
     if(lcMediaPerms&&!lcMediaPerms.allowChat)fail(403,'forbidden');
     let rawPol={};try{rawPol=JSON.parse(a.g.chat_policy||'{}')}catch{}
     const caps=effectiveChatCaps(normalizeChatPolicy(rawPol),a.role,user.id);
     const hdrDec=(name,max=160)=>{try{return str(decodeURIComponent(String(req.headers[name]||'')),max)}catch{return ''}};
     const chatId=hdrDec('x-media-chat',150);
     let roomVal=null;
     if(chatId){
      const roomRow=get("SELECT * FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",chatId,gid);
      if(!roomRow)fail(404,'not_found');
      try{roomVal=JSON.parse(roomRow.value||'{}')||{}}catch{roomVal={}}
      if(!isUserInChatRoom(db,gid,a.g?.owner_id,roomVal,user))fail(403,'forbidden');
      assertDirectRoomNotBlocked(gid,a.g?.owner_id,roomVal,user.id);
     }
     const rawFilename=hdrDec('x-media-filename',180)||'file.bin';
     const rawMime=str(req.headers['x-media-mime']||req.headers['content-type']||'',100);
     const prefKind=str(req.headers['x-media-kind'],20);
     const resolved=resolveGroupMediaType(rawMime,rawFilename,prefKind);
     if(!resolved)fail(400,'unsupported_media');
     if(resolved.kind==='voice'){if(!caps.voice)fail(403,'forbidden')}
     else if(resolved.mime.startsWith('image/')){if(!caps.photo)fail(403,'forbidden')}
     else{if(!caps.files)fail(403,'forbidden')}
     const chunks=[];let total=0;
     for await(const c of req){
      total+=c.length;
      if(total>MAX_MEDIA_BYTES)fail(413,'too_large');
      chunks.push(c);
     }
     if(!total)fail(400,'invalid');
     const buf=Buffer.concat(chunks,total);
     if(!verifyMediaMagicBytes(buf,resolved.mime))fail(400,'invalid_file_signature');
     const encMediaBuf=encryptStoredBlob(db,buf);
     const rawThumbHdr=String(req.headers['x-media-thumb']||'').trim();
     const validThumb=/^data:image\/(?:jpeg|webp|png);base64,[A-Za-z0-9+/=]{16,18000}$/.test(rawThumbHdr)?rawThumbHdr:'';
     const title=hdrDec('x-media-title',120)||rawFilename.replace(/\.[^.]+$/,'')||'Файл';
     const note=hdrDec('x-media-note',400);
     assertCleanChatText(db,hdrDec('x-media-title',120),note);
     const notifyChat=resolved.kind==='voice'||String(req.headers['x-media-notify']||'')==='1';
     const mid='med-'+id();
     const storageName=mid+resolved.ext;
     const safeFilename=cleanCtrl(path.basename(rawFilename)).replace(/[\r\n]/g,'')||storageName;
     writeFileSync(path.join(mediaDir,storageName),encMediaBuf);
     void cloudSync.uploadMedia(storageName,'application/octet-stream',encMediaBuf);
     const nowMs=Date.now();
     try{
      run('INSERT INTO group_media(id,group_id,author_id,author_name,kind,title,note,filename,mime,size,storage_name,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',mid,gid,user.id,user.name,resolved.kind,title,note,safeFilename,resolved.mime,buf.length,storageName,nowMs);
      let msgId='';
      let liveMediaMsg=null;
      const gNameMedia=a.g?.name||'';
      if(notifyChat){
       msgId='message-'+id();
       const plainMsgText=title+(note?' — '+note:'');
       const msgVal={title:'',text:encryptStoredText(db,plainMsgText),mediaId:mid,author:user.name,from:user.name,createdAt:new Date(nowMs).toISOString(),date:new Date(nowMs).toISOString()};
       if(chatId)msgVal.chatId=chatId;
       if(validThumb)msgVal.thumb=validThumb;
       run('INSERT INTO annotations VALUES(?,?,?,?,?)','message',msgId,gid,user.id,JSON.stringify(msgVal));
       if(chatId&&roomVal){
        roomVal=rescueOrphanedChatRoomOnSend(gid,a.g?.owner_id,chatId,roomVal,user,new Date(nowMs).toISOString());
       }
       const rawMediaPrefs=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
       let mediaPrefs={};try{mediaPrefs=rawMediaPrefs?JSON.parse(rawMediaPrefs):{}}catch{mediaPrefs={}}
       const mReadMap=mediaPrefs.chatReadAt&&typeof mediaPrefs.chatReadAt==='object'&&!Array.isArray(mediaPrefs.chatReadAt)?mediaPrefs.chatReadAt:{};
       mReadMap[gid]=Math.max(Number(mReadMap[gid]||0),nowMs);
       if(chatId)mReadMap[chatId]=Math.max(Number(mReadMap[chatId]||0),nowMs);
       mediaPrefs.chatReadAt=mReadMap;
       run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(mediaPrefs));
       liveMediaMsg={...msgVal,text:plainMsgText,id:msgId,group:gid,chatId:chatId||'',authorId:user.id};
       const gName=gNameMedia;
       const mediaReceiptKey=chatId||gid;
       const pushPrefix=resolved.kind==='voice'?'🎤 ':'🎵 ';
       if(chatId&&roomVal){
        const rawTargetUids=resolveChatRoomUserIds(db,gid,a.g?.owner_id,roomVal.memberSpecs,roomVal);
        const targetUids=filterOutBlockedRecipients(user.id,rawTargetUids);
        const onlinePeers=targetUids.filter(uid=>uid&&uid!==user.id&&[...sseClients].some(c=>c.userId===uid));
        if(onlinePeers.length)markUsersChatDelivered(onlinePeers,mediaReceiptKey,nowMs);
        const pushTargets=targetUids.filter(uid=>uid&&uid!==user.id);
        if(pushTargets.length){
         const roomLabel=roomVal.title?roomVal.title+(gName?' · '+gName:''):(gName||'');
         push.sendToUsers(pushTargets,lang=>({title:pushPrefix+pushText(lang,'newMedia')+(roomLabel?' · '+roomLabel:''),body:title,url:'/app/?ntf='+encodeURIComponent(`med|${mid}|${gid}|${chatId}`),ntf:`med|${mid}|${gid}|${chatId}`,tag:'med-'+mid})).then(pRes=>{
          if(pRes?.deliveredUserIds?.length){
           const dNow=Math.max(Date.now(),nowMs);
           if(markUsersChatDelivered(pRes.deliveredUserIds,mediaReceiptKey,dNow).length){
            void cloudSync.flush();
            broadcastToUsers([user.id],{kind:'chat-receipt',groupId:gid,chatId,keys:[mediaReceiptKey],deliveredAt:dNow,readAt:0,actorId:pRes.deliveredUserIds[0],ts:dNow});
           }
          }
         }).catch(()=>{});
        }
       }else{
        const grpUids=filterOutBlockedRecipients(user.id,push.getGroupMemberUserIds(gid));
        const onlinePeers=grpUids.filter(uid=>uid&&uid!==user.id&&[...sseClients].some(c=>c.userId===uid));
        if(onlinePeers.length)markUsersChatDelivered(onlinePeers,mediaReceiptKey,nowMs);
        push.notifyGroup(gid,user.id,lang=>({title:pushPrefix+pushText(lang,'newMedia')+(gName?' · '+gName:''),body:title,url:'/app/?ntf='+encodeURIComponent(`med|${mid}|${gid}|`),ntf:`med|${mid}|${gid}|`,tag:'med-'+mid})).then(pRes=>{
         if(pRes?.deliveredUserIds?.length){
          const dNow=Math.max(Date.now(),nowMs);
          if(markUsersChatDelivered(pRes.deliveredUserIds,mediaReceiptKey,dNow).length){
           void cloudSync.flush();
           broadcastToUsers([user.id],{kind:'chat-receipt',groupId:gid,chatId:'',keys:[mediaReceiptKey],deliveredAt:dNow,readAt:0,actorId:pRes.deliveredUserIds[0],ts:dNow});
          }
         }
        }).catch(()=>{});
       }
      }
      void cloudSync.flush();
      const liveMediaItem={id:mid,group:gid,groupId:gid,chatId:chatId||'',chatTitle:roomVal?.title||'',authorId:user.id,authorName:user.name,kind:resolved.kind,title,note,filename:safeFilename,mime:resolved.mime,size:buf.length,createdAt:nowMs,...(validThumb?{thumb:validThumb}:{})};
      if(chatId&&roomVal){
       const mediaTargetUids=filterOutBlockedRecipients(user.id,resolveChatRoomUserIds(db,gid,a.g?.owner_id,roomVal.memberSpecs,roomVal));
       broadcastToUsers(mediaTargetUids,{kind:'media',groupId:gid,groupName:gNameMedia,chatId,chatTitle:roomVal.title||'',mediaId:mid,msgId,actorId:user.id,ts:nowMs,mediaItem:liveMediaItem,msg:liveMediaMsg});
      }else{
       broadcastToGroup(gid,{kind:'media',groupId:gid,groupName:gNameMedia,chatId:'',chatTitle:'',mediaId:mid,msgId,actorId:user.id,ts:nowMs,mediaItem:liveMediaItem,msg:liveMediaMsg});
      }
     }catch(err){
      try{unlinkSync(path.join(mediaDir,storageName))}catch{}
      throw err;
     }
     const state=getWorkspaceState(db,user);
     const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
     return response(res,201,{...state,appearance,mediaId:mid});
    }
    const mediaItemMatch=route.match(/^\/api\/media\/([a-zA-Z0-9_-]{1,150})$/);
    if(mediaItemMatch){
     const mid=mediaItemMatch[1];
     const row=get('SELECT * FROM group_media WHERE id=?',mid);
     if(!row)fail(404,'not_found');
     const a=groupAccess(user,row.group_id);
     let anyMsgRef=false,anyVisibleMsgRef=false;
     for(const mRow of all("SELECT value FROM annotations WHERE group_id=? AND kind='message'",row.group_id)){
      let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
      if(mv.mediaId===mid){
       anyMsgRef=true;
       const delForViewer=Array.isArray(mv.deletedFor)&&mv.deletedFor.includes(user.id);
       if(!delForViewer)anyVisibleMsgRef=true;
       if(mv.chatId){
        const rRow=get("SELECT value FROM annotations WHERE id=? AND group_id=? AND kind='chatroom'",mv.chatId,row.group_id);
        let rv={};try{rv=JSON.parse(rRow?.value||'{}')||{}}catch{}
        if(!rRow||!isUserInChatRoom(db,row.group_id,a.g?.owner_id,rv,user))fail(403,'forbidden');
       }
      }
     }
     if(anyMsgRef&&!anyVisibleMsgRef)fail(403,'forbidden');
     if(req.method==='GET'||req.method==='HEAD'){
      const filePath=path.join(mediaDir,path.basename(row.storage_name));
      let st=statSync(filePath,{throwIfNoEntry:false});
      if(!st?.isFile()&&cloudSync.enabled){
       const restored=await cloudSync.downloadMedia(row.storage_name);
       if(restored){writeFileSync(filePath,restored);st=statSync(filePath,{throwIfNoEntry:false})}
      }
      if(!st?.isFile())fail(404,'not_found');
      const plainBuf=decryptStoredBlob(db,readFileSync(filePath));
      const total=plainBuf.length;
      const asciiName=row.filename.replace(/[^\x20-\x7e]/g,'_').replace(/["\\]/g,'_');
      const isDownload=url.searchParams.get('download')==='1'||row.mime==='application/pdf';
      const disp=`${isDownload?'attachment':'inline'}; filename="${asciiName}"; filename*=UTF-8''${encodeURIComponent(row.filename)}`;
      const baseHeaders={'Content-Type':row.mime,'Accept-Ranges':'bytes','Content-Disposition':disp,'Cache-Control':'private, max-age=31536000, immutable','X-Content-Type-Options':'nosniff'};
      const rangeHeader=req.headers.range;
      if(typeof rangeHeader==='string'&&rangeHeader.startsWith('bytes=')){
       const m=rangeHeader.match(/^bytes=(\d*)-(\d*)$/);
       if(!m||(m[1]===''&&m[2]==='')){
        res.writeHead(416,{'Content-Range':`bytes */${total}`});res.end();return;
       }
       let start,end;
       if(m[1]===''){
        const suffix=Math.min(total,Number(m[2]));
        start=Math.max(0,total-suffix);
        end=total-1;
       }else{
        start=Number(m[1]);
        end=m[2]===''?total-1:Math.min(total-1,Number(m[2]));
       }
       if(!Number.isFinite(start)||!Number.isFinite(end)||start<0||start>end||end>=total){
        res.writeHead(416,{'Content-Range':`bytes */${total}`});res.end();return;
       }
       res.writeHead(206,{...baseHeaders,'Content-Range':`bytes ${start}-${end}/${total}`,'Content-Length':end-start+1});
       if(req.method==='HEAD'){res.end();return}
       res.end(plainBuf.subarray(start,end+1));
       return;
      }
      res.writeHead(200,{...baseHeaders,'Content-Length':total});
      if(req.method==='HEAD'){res.end();return}
      res.end(plainBuf);
      return;
     }
     if(req.method==='DELETE'){
      if(a.role!=='coach'&&!(a.role==='assistant'&&row.author_id===user.id))fail(403,'forbidden');
      run('DELETE FROM group_media WHERE id=?',mid);
      for(const mRow of all("SELECT id,value FROM annotations WHERE group_id=? AND kind='message'",row.group_id)){
       let mv={};try{mv=JSON.parse(mRow.value||'{}')||{}}catch{}
       if(mv.mediaId===mid)run("DELETE FROM annotations WHERE id=? AND group_id=? AND kind='message'",mRow.id,row.group_id);
      }
      try{unlinkSync(path.join(mediaDir,path.basename(row.storage_name)))}catch{}
      void cloudSync.deleteMedia(row.storage_name);
      broadcastToGroup(row.group_id,{kind:'media-delete',groupId:row.group_id,mediaId:mid,actorId:user.id,ts:Date.now()});
      const state=getWorkspaceState(db,user);
      const appearance=get('SELECT theme FROM user_appearance WHERE user_id=?',user.id)?.theme??null;
      return response(res,200,{...state,appearance});
     }
    }
    fail(404,'not_found');
   }
   if(req.method!=='GET'&&req.method!=='HEAD')fail(405,'method');
   if((route==='/download/StepTogether.apk'||route==='/download/steptogether.apk'||route==='/download/our-stage.apk')&&downloadAPK){
    const file=statSync(downloadAPK,{throwIfNoEntry:false});
    if(!file?.isFile())fail(404,'not_found');
    if(req.method==='GET'){recordDownload(db,'apk',req.headers['user-agent']||'');void cloudSync.flush()}
    res.writeHead(200,{'Content-Type':'application/vnd.android.package-archive','Content-Disposition':'attachment; filename="StepTogether.apk"','Content-Length':file.size,'Cache-Control':'no-store'});
    if(req.method==='HEAD'){res.end();return}
    const download=createReadStream(downloadAPK);
    download.on('error',()=>res.destroy());
    res.on('close',()=>download.destroy());
    download.pipe(res);
    return;
   }
   const rawPathInvite=route.startsWith('/invite/')?(()=>{try{return decodeURIComponent(route.slice('/invite/'.length)).split('/')[0]}catch{return ''}})():'';
   const validPathInvite=/^[A-Za-z0-9_-]{8,160}$/.test(rawPathInvite)?rawPathInvite:'';
   const file=validPathInvite?'auth.html':(Object.hasOwn(assets,route)?assets[route]:null);if(!file)fail(404,'not_found');
   const inlineScript=route.startsWith('/app/')?" 'unsafe-inline'":'';
   const inlineStyle=(route.startsWith('/app/')||route.startsWith('/owner'))?" 'unsafe-inline'":'';
   const fullPath=path.join(base,'public',file),st=statSync(fullPath);
   const etag=`"${st.size.toString(16)}-${Math.trunc(st.mtimeMs).toString(16)}"`;
   const csp=`default-src 'self'; img-src 'self' data: blob: https:; media-src 'self' blob:; script-src 'self'${inlineScript}; style-src 'self'${inlineStyle}; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'`;
   const ext=path.extname(file);
   const cacheHeader=ext==='.png'?'public, max-age=86400':'no-cache';
   if(req.headers['if-none-match']===etag){res.writeHead(304,{'ETag':etag,'Cache-Control':cacheHeader,'Vary':'Accept-Encoding','Content-Security-Policy':csp});res.end();return}
   const rawContent=readFileSync(fullPath);
   const canGzip=['.js','.css','.html','.webmanifest'].includes(ext)&&String(req.headers['accept-encoding']||'').includes('gzip');
   const payload=canGzip?gzipSync(rawContent):rawContent;
   const headers={'Content-Type':contentTypes[ext],'Content-Security-Policy':csp,'ETag':etag,'Cache-Control':cacheHeader,'Vary':'Accept-Encoding','Content-Length':payload.length};
   if(canGzip)headers['Content-Encoding']='gzip';
   res.writeHead(200,headers);res.end(req.method==='HEAD'?undefined:payload);
  }catch(error){if(!res.headersSent)response(res,error.status||500,{error:error.status?error.message:'server_error',...(error.extra||{})});else res.end()}
 });
 server.requestTimeout=120000;server.headersTimeout=15000;
 return{db,server,push,cloudSync,runPollReminderSweep,runMailQueueSweep,runMediaRetentionSweep,setPublicOrigin(value){const u=new URL(value);if(u.protocol!=='https:'||u.pathname!=='/'||u.username||u.password||u.search||u.hash)throw Error('Invalid public origin');publicOrigin=u.origin},start:async()=>{await cloudSync.bootstrap();void runMailQueueSweep().catch(()=>{});void runMediaRetentionSweep().catch(()=>{});return new Promise(resolve=>server.listen(port,host,()=>{push.startScheduler();resolve(server.address())}))},close:async()=>{clearInterval(syncTimer);clearInterval(ssePingTimer);clearInterval(pollRemindTimer);clearInterval(mailQueueTimer);clearInterval(mediaRetentionTimer);for(const c of sseClients){try{c.res.end()}catch{}}sseClients.clear();push.stopScheduler();await cloudSync.flush();return new Promise(resolve=>server.close(()=>{db.close();resolve()}))}};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
 ensureAssetsUnpacked();
 const port=Number(process.env.PORT)||8790;
 const host=process.env.PORT?'0.0.0.0':(process.env.HOST||'127.0.0.1');
 const apkPath=path.join(base,'StepTogether.apk');
 const app=createHomeServer({port,host,downloadAPK:existsSync(apkPath)?apkPath:undefined});
 const extOrigin=(process.env.RENDER_EXTERNAL_URL||process.env.PUBLIC_ORIGIN||'').trim();
 if(extOrigin){try{app.setPublicOrigin(extOrigin.replace(/\/+$/,''))}catch{}}
 const address=await app.start();
 console.log(`StepTogether cloud server: http://${host}:${address.port}/ (Supabase sync: ${app.cloudSync.enabled})`);
 let shuttingDown=false;
 for(const sig of ['SIGTERM','SIGINT']){
  process.on(sig,()=>{
   if(shuttingDown)return;
   shuttingDown=true;
   app.close().catch(()=>{}).finally(()=>process.exit(0));
  });
 }
}
