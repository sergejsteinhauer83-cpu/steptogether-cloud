import {createCipheriv,createDecipheriv,createHash,randomBytes} from 'node:crypto';
import {getAdminQuotaStatus,getLegalAndAdsConfig,getUserAdFreeRecord,isAdminAdsDisabled,listAllAddonOrders} from './supabase-sync.mjs';
import {getPublicStoreBillingCatalog} from './store-billing.mjs';
import {assertCleanChatText} from './profanity-filter.mjs';
import {ALLOWED_CHAT_REACTION_EMOJIS} from './translate.mjs';
const json=(v,fallback={})=>{try{return JSON.parse(v||'null')??fallback}catch{return fallback}};
const deny=(message='forbidden',status=403)=>{const e=new Error(message);e.status=status;throw e};
const cleanCtrl=s=>s.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g,'');
const text=(v,max=200)=>typeof v==='string'?cleanCtrl(v).trim().slice(0,max):'';
const validPhone=v=>{const s=String(v||'').trim();return /^\+?[\d\s().-]{6,35}$/.test(s)&&s.replace(/\D/g,'').length>=6};
export function computeAgeYears(birthDate,refIso=''){
 const s=typeof birthDate==='string'?birthDate.trim():'';
 if(!/^\d{4}-\d{2}-\d{2}$/.test(s))return null;
 const [by,bm,bd]=s.split('-').map(Number);
 const chk=new Date(Date.UTC(by,bm-1,bd));
 if(chk.getUTCFullYear()!==by||chk.getUTCMonth()+1!==bm||chk.getUTCDate()!==bd)return null;
 const todayStr=/^\d{4}-\d{2}-\d{2}$/.test(refIso)?refIso:new Date().toISOString().slice(0,10);
 if(s<'1900-01-01'||s>todayStr)return null;
 const [ty,tm,td]=todayStr.split('-').map(Number);
 let age=ty-by;
 if(tm<bm||(tm===bm&&td<bd))age-=1;
 return age>=0&&age<=125?age:null;
}
export function getUserBlockedIds(db,userId){
 if(!userId)return[];
 const raw=db.prepare('SELECT value FROM preferences WHERE user_id=?').get(userId)?.value;
 const p=json(raw,{});
 if(!Array.isArray(p.blockedUserIds))return[];
 return[...new Set(p.blockedUserIds.map(x=>text(x,100)).filter(x=>x&&x!==userId))].slice(0,200);
}
export function isEitherUserBlocked(db,userAId,userBId){
 if(!userAId||!userBId||userAId===userBId)return false;
 return getUserBlockedIds(db,userAId).includes(userBId)||getUserBlockedIds(db,userBId).includes(userAId);
}
export const PREVIOUS_RELEASES_ARCHIVE=[
 {versionCode:43,versionName:'1.2.2',date:'22.12.2026'},
 {versionCode:42,versionName:'1.2.1',date:'21.12.2026'},
 {versionCode:41,versionName:'1.2.0',date:'21.12.2026'}
];
export const UI_LAYOUT_GROUPS=['nav','homeStats','homeSections','settings'];
export function normalizeUiLayoutSlot(raw){
 const s=raw&&typeof raw==='object'&&!Array.isArray(raw)?raw:{};
 const out={};
 for(const g of UI_LAYOUT_GROUPS){
  const arr=Array.isArray(s[g])?s[g]:[];
  const clean=[];
  for(const item of arr){
   const id=typeof item==='string'?item.trim():'';
   if(/^[a-zA-Z0-9_-]{1,40}$/.test(id)&&!clean.includes(id))clean.push(id);
   if(clean.length>=24)break;
  }
  out[g]=clean;
 }
 return out;
}
export function normalizeUiLayout(raw){
 const r=raw&&typeof raw==='object'&&!Array.isArray(raw)?raw:{};
 return{
  mobile:normalizeUiLayoutSlot(r.mobile),
  desktop:normalizeUiLayoutSlot(r.desktop)
 };
}
export function normalizeChildPermissions(raw){
 const p=raw&&typeof raw==='object'&&!Array.isArray(raw)?raw:{};
 return{
  showPhoto:p.showPhoto!==false,
  allowPhotoChange:p.allowPhotoChange!==false,
  allowChat:p.allowChat!==false,
  allowAbsence:p.allowAbsence===true,
  allowPasswordChange:p.allowPasswordChange!==false
 };
}
export function getLinkedChildPermissions(db,user,refIso=''){
 const m=String(user?.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/);
 if(!m)return null;
 const row=db.prepare('SELECT details FROM memberships WHERE id=?').get(m[1]);
 const det=json(row?.details);
 const age=computeAgeYears(det.birthDate,refIso);
 if(age!==null&&age>=18)return null;
 return normalizeChildPermissions(det.childPermissions);
}
function getChildPwKey(db,createIfMissing=false){
 let hex=db.prepare("SELECT value FROM platform_settings WHERE key='child_pw_cipher_key'").get()?.value||'';
 if(!/^[0-9a-f]{64}$/i.test(hex)){
  if(!createIfMissing)return null;
  hex=randomBytes(32).toString('hex');
  db.prepare("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('child_pw_cipher_key',?)").run(hex);
 }
 return Buffer.from(hex,'hex');
}
export function encryptChildPassword(db,plain){
 if(typeof plain!=='string'||!plain)return '';
 const key=getChildPwKey(db,true);
 const iv=randomBytes(12);
 const cipher=createCipheriv('aes-256-gcm',key,iv);
 const ct=Buffer.concat([cipher.update(plain,'utf8'),cipher.final()]);
 const tag=cipher.getAuthTag();
 return `${iv.toString('hex')}:${tag.toString('hex')}:${ct.toString('hex')}`;
}
export function decryptChildPassword(db,enc){
 if(typeof enc!=='string'||!enc.includes(':'))return '';
 const parts=enc.split(':');
 if(parts.length!==3)return '';
 const key=getChildPwKey(db,false);
 if(!key)return '';
 try{
  const decipher=createDecipheriv('aes-256-gcm',key,Buffer.from(parts[0],'hex'));
  decipher.setAuthTag(Buffer.from(parts[1],'hex'));
  return Buffer.concat([decipher.update(Buffer.from(parts[2],'hex')),decipher.final()]).toString('utf8');
 }catch{return ''}
}
const STENC_BLOB_MAGIC=Buffer.from('STENC1','utf8');
const STENC_TEXT_PREFIX='stenc1:';
function getStorageCipherKey(db,createIfMissing=false){
 const envHex=String(process.env.MEDIA_CIPHER_KEY||'').trim();
 if(/^[0-9a-f]{64}$/i.test(envHex))return Buffer.from(envHex,'hex');
 let hex=db.prepare("SELECT value FROM platform_settings WHERE key='storage_cipher_key_v1'").get()?.value||'';
 if(!/^[0-9a-f]{64}$/i.test(hex)){
  if(!createIfMissing)return null;
  hex=randomBytes(32).toString('hex');
  db.prepare("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('storage_cipher_key_v1',?)").run(hex);
 }
 return Buffer.from(hex,'hex');
}
export function encryptStoredBlob(db,plainBuf){
 if(!Buffer.isBuffer(plainBuf)||!plainBuf.length)return plainBuf;
 if(plainBuf.length>=6&&plainBuf.subarray(0,6).equals(STENC_BLOB_MAGIC))return plainBuf;
 const key=getStorageCipherKey(db,true);
 const iv=randomBytes(12);
 const cipher=createCipheriv('aes-256-gcm',key,iv);
 const ct=Buffer.concat([cipher.update(plainBuf),cipher.final()]);
 const tag=cipher.getAuthTag();
 return Buffer.concat([STENC_BLOB_MAGIC,iv,tag,ct]);
}
export function decryptStoredBlob(db,rawBuf){
 const buf=Buffer.isBuffer(rawBuf)?rawBuf:Buffer.from(rawBuf||[]);
 if(buf.length<34||!buf.subarray(0,6).equals(STENC_BLOB_MAGIC))return buf;
 const key=getStorageCipherKey(db,false);
 if(!key)return buf;
 try{
  const iv=buf.subarray(6,18);
  const tag=buf.subarray(18,34);
  const ct=buf.subarray(34);
  const decipher=createDecipheriv('aes-256-gcm',key,iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct),decipher.final()]);
 }catch{return buf}
}
export function encryptStoredText(db,plain){
 if(typeof plain!=='string'||!plain)return plain||'';
 if(plain.startsWith(STENC_TEXT_PREFIX))return plain;
 const key=getStorageCipherKey(db,true);
 const iv=randomBytes(12);
 const cipher=createCipheriv('aes-256-gcm',key,iv);
 const ct=Buffer.concat([cipher.update(plain,'utf8'),cipher.final()]);
 const tag=cipher.getAuthTag();
 return `${STENC_TEXT_PREFIX}${iv.toString('hex')}:${tag.toString('hex')}:${ct.toString('hex')}`;
}
export function decryptStoredText(db,raw){
 if(typeof raw!=='string'||!raw.startsWith(STENC_TEXT_PREFIX))return typeof raw==='string'?raw:'';
 const rest=raw.slice(STENC_TEXT_PREFIX.length).split(':');
 if(rest.length!==3)return raw;
 const key=getStorageCipherKey(db,false);
 if(!key)return raw;
 try{
  const decipher=createDecipheriv('aes-256-gcm',key,Buffer.from(rest[0],'hex'));
  decipher.setAuthTag(Buffer.from(rest[1],'hex'));
  return Buffer.concat([decipher.update(Buffer.from(rest[2],'hex')),decipher.final()]).toString('utf8');
 }catch{return raw}
}
export function hydratePollObject(db,rawPoll,fullCands=[],nowMs=Date.now()){
 if(!rawPoll||typeof rawPoll!=='object'||!Array.isArray(rawPoll.options))return null;
 const candByUid=new Map();
 for(const c of (fullCands||[])){
  if(c?.userId&&!candByUid.has(c.userId))candByUid.set(c.userId,c);
 }
 const deadlineMs=Number(rawPoll.deadlineMs)||0;
 const hasDeadline=Boolean(rawPoll.hasDeadline&&(rawPoll.deadlineDate||deadlineMs>0));
 const closed=Boolean(rawPoll.closedManual||(hasDeadline&&deadlineMs>0&&nowMs>=deadlineMs));
 const snapNames=(rawPoll.voterNames&&typeof rawPoll.voterNames==='object')?rawPoll.voterNames:{};
 const options=rawPoll.options.map((opt,idx)=>{
  const oid=text(String(opt?.id||('opt-'+(idx+1))),120)||('opt-'+(idx+1));
  const otext=text(opt?.text,100);
  const voterIds=[...new Set((Array.isArray(opt?.voterIds)?opt.voterIds:[]).map(x=>text(String(x||''),150)).filter(Boolean))];
  const voters=voterIds.map(uid=>{
   const c=candByUid.get(uid);
   if(c)return{userId:uid,name:c.name||'',photoUrl:c.photoUrl||''};
   const u=db.prepare('SELECT name FROM users WHERE id=?').get(uid);
   return{userId:uid,name:u?.name||snapNames[uid]||'',photoUrl:''};
  });
  return{id:oid,text:otext,voterIds,voters};
 }).filter(o=>Boolean(o.text));
 return{
  question:text(rawPoll.question,300),
  multi:Boolean(rawPoll.multi),
  hasDeadline,
  deadlineDate:text(rawPoll.deadlineDate,10),
  deadlineTime:text(rawPoll.deadlineTime,5),
  deadlineMs,
  dailyRemind:Boolean(rawPoll.dailyRemind),
  closedManual:Boolean(rawPoll.closedManual),
  closed,
  edited:Boolean(rawPoll.edited),
  options
 };
}
export const CHAT_POLICY_ROLES=['assistant','parent','student'];
export const CHAT_CAP_KEYS=['chat','photo','files','voice'];
export const DEFAULT_CHAT_POLICY={
 assistant:{chat:true,photo:true,files:true,voice:true},
 parent:{chat:true,photo:true,files:true,voice:true},
 student:{chat:true,photo:true,files:true,voice:true}
};
export function normalizeChatPolicy(raw,allowedUserIds=null){
 const src=raw&&typeof raw==='object'&&!Array.isArray(raw)?raw:{};
 const rawRoles=src.roles&&typeof src.roles==='object'&&!Array.isArray(src.roles)?src.roles:{};
 const roles={};
 for(const r of CHAT_POLICY_ROLES){
  const rr=rawRoles[r]&&typeof rawRoles[r]==='object'&&!Array.isArray(rawRoles[r])?rawRoles[r]:{};
  const def=DEFAULT_CHAT_POLICY[r];
  roles[r]={};
  for(const k of CHAT_CAP_KEYS)roles[r][k]=typeof rr[k]==='boolean'?rr[k]:def[k];
 }
 const rawUsers=src.users&&typeof src.users==='object'&&!Array.isArray(src.users)?src.users:{};
 const users={};
 for(const [uid,uval]of Object.entries(rawUsers)){
  if(typeof uid!=='string'||!uid||uid.length>150)continue;
  if(allowedUserIds instanceof Set&&!allowedUserIds.has(uid))continue;
  if(!uval||typeof uval!=='object'||Array.isArray(uval))continue;
  const entry={};
  for(const k of CHAT_CAP_KEYS)if(typeof uval[k]==='boolean')entry[k]=uval[k];
  if(Object.keys(entry).length)users[uid]=entry;
 }
 return{roles,users};
}
export function effectiveChatCaps(_policy,_role,_userId){
 return{chat:true,photo:true,files:true,voice:true};
}
export const VALID_NOTICE_AUDIENCES=['all','kids','parents','participants','coaches'];
export function normalizeNoticeAudiences(raw){
 if(!Array.isArray(raw)||!raw.length)return['all'];
 const clean=[...new Set(raw.map(x=>typeof x==='string'?x.trim():'').filter(x=>VALID_NOTICE_AUDIENCES.includes(x)))];
 if(!clean.length||clean.includes('all'))return['all'];
 return clean;
}
export function canUserSeeNotice(role,isLinkedChild,noticeVal){
 if(role==='teacher'||role==='assistant'||role==='coach')return true;
 const aud=normalizeNoticeAudiences(noticeVal?.audiences);
 if(aud.includes('all'))return true;
 if(role==='parent')return aud.includes('parents');
 if(role==='student')return isLinkedChild?aud.includes('kids'):aud.includes('participants');
 return false;
}
export function resolveNoticeTargetUserIds(db,gid,ownerId,audiences){
 const aud=normalizeNoticeAudiences(audiences);
 const allMode=aud.includes('all');
 const uids=new Set();
 if(ownerId)uids.add(ownerId);
 const rows=db.prepare('SELECT m.user_id,m.role,u.email FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=?').all(gid);
 for(const r of rows){
  if(r.role==='assistant'){
   uids.add(r.user_id);
  }else if(r.role==='parent'){
   if(allMode||aud.includes('parents'))uids.add(r.user_id);
  }else if(r.role==='student'){
   const isKid=/^child-[a-zA-Z0-9_-]+@invite\.local$/.test(String(r.email||''));
   if(allMode||(isKid?aud.includes('kids'):aud.includes('participants')))uids.add(r.user_id);
  }
 }
 return[...uids];
}
export function viewerOwnChatSpecs(db,gid,user){
 if(!user?.id||!gid)return[];
 const cm=String(user.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/);
 if(cm){
  const rootId=cm[1];
  const specs=new Set(['child:'+rootId]);
  for(const pm of db.prepare("SELECT id,details FROM memberships WHERE group_id=? AND role='parent'").all(gid)){
   const pd=json(pm.details);
   const canon=pd.linkedFrom||pm.id;
   if(pm.id===rootId||pd.sameChildOf===rootId||canon===rootId)specs.add('child:'+canon);
  }
  return[...specs];
 }
 return['user:'+user.id];
}
export function buildGroupChatCandidates(db,gid,ownerId,{includeOwner=false}={}){
 if(!gid)return[];
 const rows=db.prepare('SELECT m.*,u.name,u.email FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=?').all(gid);
 const photoCache=new Map();
 const photoUrlFor=key=>{
  if(!key)return'';
  if(!photoCache.has(key)){
   const row=db.prepare('SELECT updated_at FROM user_photos WHERE photo_key=?').get(key);
   photoCache.set(key,row?`/api/photo/${encodeURIComponent(key)}?v=${row.updated_at}`:'');
  }
  return photoCache.get(key);
 };
 const parentsByUser=new Map();
 const coachesByUser=new Map();
 const childrenByCanon=new Map();
 const studentsByUser=new Map();
 const parentNameCache=new Map();
 const getParentFullName=(uid,fallback)=>{
  if(!parentNameCache.has(uid)){
   const pp=json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(uid)?.value).parentProfile||{};
   const full=[pp.firstName,pp.lastName].filter(Boolean).join(' ').trim();
   parentNameCache.set(uid,full||fallback||'');
  }
  return parentNameCache.get(uid);
 };
 if(includeOwner&&ownerId){
  const ownerRow=db.prepare('SELECT id,name FROM users WHERE id=?').get(ownerId);
  const cp=json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(ownerId)?.value).coachProfile||{};
  const ownerName=[cp.firstName,cp.lastName].filter(Boolean).join(' ').trim()||ownerRow?.name||'';
  if(ownerName)coachesByUser.set(ownerId,{spec:'user:'+ownerId,userId:ownerId,photoUrl:photoUrlFor('coach-'+ownerId),name:ownerName,category:'assistant',isOwner:true,sublabel:''});
 }
 for(const m of rows){
  if(m.role==='assistant'&&m.user_id!==ownerId){
   if(!coachesByUser.has(m.user_id)){
    coachesByUser.set(m.user_id,{spec:'user:'+m.user_id,userId:m.user_id,photoUrl:photoUrlFor('assistant-'+m.user_id)||photoUrlFor('parent-'+m.user_id),name:m.name||'',category:'assistant',sublabel:''});
   }
  }else if(m.role==='parent'){
   const det=json(m.details);
   const canonId=det.linkedFrom||m.id;
   const pFull=getParentFullName(m.user_id,m.name);
   const childFull=[det.firstName,det.lastName].filter(Boolean).join(' ').trim()||m.child||'';
   if(m.user_id!==ownerId){
    let pEntry=parentsByUser.get(m.user_id);
    if(!pEntry){
     pEntry={spec:'user:'+m.user_id,userId:m.user_id,photoUrl:photoUrlFor('parent-'+m.user_id)||photoUrlFor('assistant-'+m.user_id),name:pFull,category:'parent',kids:[]};
     parentsByUser.set(m.user_id,pEntry);
    }
    if(childFull&&!pEntry.kids.includes(childFull))pEntry.kids.push(childFull);
   }
   if(canonId&&childFull){
    const cPerms=normalizeChildPermissions(det.childPermissions);
    let cEntry=childrenByCanon.get(canonId);
    if(!cEntry){
     const rootSame=det.sameChildOf||canonId;
     const childUser=db.prepare('SELECT id FROM users WHERE email IN (?,?) LIMIT 1').get('child-'+canonId+'@invite.local','child-'+rootSame+'@invite.local');
     cEntry={spec:'child:'+canonId,userId:childUser?.id||'',showPhoto:cPerms.showPhoto,name:childFull,category:'child',parents:[]};
     childrenByCanon.set(canonId,cEntry);
    }else if(!det.linkedFrom){
     cEntry.name=childFull;
     cEntry.showPhoto=cPerms.showPhoto;
    }
    if(pFull&&!cEntry.parents.includes(pFull))cEntry.parents.push(pFull);
   }
  }else if(m.role==='student'&&m.user_id!==ownerId){
   const isLinkedChild=/^child-[a-zA-Z0-9_-]+@invite\.local$/.test(String(m.email||''));
   if(!isLinkedChild&&!studentsByUser.has(m.user_id)){
    studentsByUser.set(m.user_id,{spec:'user:'+m.user_id,userId:m.user_id,photoUrl:photoUrlFor('student-'+m.user_id),name:m.name||'',category:'child',isParticipant:true,sublabel:''});
   }
  }
 }
 const childList=[
  ...[...childrenByCanon.values()].map(c=>({spec:c.spec,userId:c.userId||'',photoUrl:c.showPhoto?photoUrlFor('child-'+c.spec.slice(6)):'',name:c.name,category:'child',sublabel:c.parents.join(', ')})),
  ...[...studentsByUser.values()]
 ].sort((a,b)=>a.name.localeCompare(b.name,'ru',{sensitivity:'base'}));
 const parentList=[...parentsByUser.values()].map(p=>({spec:p.spec,userId:p.userId||'',photoUrl:p.photoUrl||'',name:p.name,category:'parent',sublabel:p.kids.join(', ')})).sort((a,b)=>a.name.localeCompare(b.name,'ru',{sensitivity:'base'}));
 const coachList=[...coachesByUser.values()].sort((a,b)=>a.name.localeCompare(b.name,'ru',{sensitivity:'base'}));
 return[...childList,...parentList,...coachList];
}
export function filterCandidatesForRole(allCands,viewerRole,ownSpecsSet=new Set()){
 return allCands.filter(c=>{
  if(ownSpecsSet.has(c.spec))return false;
  if(viewerRole==='student')return c.category!=='parent';
  if(viewerRole==='parent')return c.category!=='child';
  return true;
 }).map(c=>viewerRole==='parent'?{...c,sublabel:''}:c);
}
export function sanitizeChatMemberSpecs(db,gid,ownerId,rawSpecs,{actorRole='coach',keepSpecs=[],includeOwner=true}={}){
 if(!Array.isArray(rawSpecs)||!gid)return[];
 const allCands=buildGroupChatCandidates(db,gid,ownerId,{includeOwner});
 const candMap=new Map(allCands.map(c=>[c.spec,c]));
 const keepSet=new Set(Array.isArray(keepSpecs)?keepSpecs:[]);
 const effRole=(actorRole==='coach'||actorRole==='teacher'||actorRole==='assistant')?'staff':actorRole;
 const out=[];
 const seen=new Set();
 for(const raw of rawSpecs){
  const s=typeof raw==='string'?raw.trim().slice(0,180):'';
  if(!s||seen.has(s))continue;
  const cand=candMap.get(s);
  if(!cand)continue;
  if(!keepSet.has(s)){
   if(effRole==='student'&&cand.category==='parent')continue;
   if(effRole==='parent'&&cand.category==='child')continue;
  }
  seen.add(s);
  out.push(s);
 }
 return out;
}
export function isUserInChatRoom(db,gid,ownerId,roomVal,user){
 if(!user?.id||!gid)return false;
 if(Array.isArray(roomVal?.leftBy)&&roomVal.leftBy.includes(user.id))return false;
 if(roomVal?.createdBy){
  if(roomVal.createdBy===user.id)return true;
 }else if(user.id===ownerId){
  return true;
 }
 const specs=new Set(Array.isArray(roomVal?.memberSpecs)?roomVal.memberSpecs:[]);
 if(specs.has('user:'+user.id))return true;
 const cm=String(user.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/);
 if(cm){
  const rootId=cm[1];
  if(specs.has('child:'+rootId))return true;
  for(const pm of db.prepare("SELECT id,details FROM memberships WHERE group_id=? AND role='parent'").all(gid)){
   const pd=json(pm.details);
   const canon=pd.linkedFrom||pm.id;
   if((pm.id===rootId||pd.sameChildOf===rootId||canon===rootId)&&specs.has('child:'+canon))return true;
  }
 }
 return false;
}
export function resolveChatRoomUserIds(db,gid,ownerId,memberSpecs,roomVal=null){
 const uids=new Set();
 if(roomVal?.createdBy)uids.add(roomVal.createdBy);
 else if(ownerId)uids.add(ownerId);
 const validSpecs=sanitizeChatMemberSpecs(db,gid,ownerId,memberSpecs);
 const specSet=new Set(validSpecs);
 for(const s of validSpecs){
  if(s.startsWith('user:'))uids.add(s.slice(5));
 }
 const childSpecs=validSpecs.filter(s=>s.startsWith('child:'));
 if(childSpecs.length){
  const stuRows=db.prepare("SELECT u.id,u.email FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=? AND m.role='student'").all(gid);
  const pRows=db.prepare("SELECT id,details FROM memberships WHERE group_id=? AND role='parent'").all(gid);
  for(const sr of stuRows){
   const cm=String(sr.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/);
   if(!cm)continue;
   const rootId=cm[1];
   if(specSet.has('child:'+rootId)){uids.add(sr.id);continue}
   for(const pm of pRows){
    const pd=json(pm.details);
    const canon=pd.linkedFrom||pm.id;
    if((pm.id===rootId||pd.sameChildOf===rootId||canon===rootId)&&specSet.has('child:'+canon)){uids.add(sr.id);break}
   }
  }
 }
 const leftSet=new Set(Array.isArray(roomVal?.leftBy)?roomVal.leftBy:[]);
 return[...uids].filter(uid=>!leftSet.has(uid));
}
export function initWorkspace(db){
 db.exec(`CREATE TABLE IF NOT EXISTS preferences(user_id TEXT PRIMARY KEY REFERENCES users(id),value TEXT NOT NULL DEFAULT '{}');
 CREATE TABLE IF NOT EXISTS annotations(kind TEXT NOT NULL,id TEXT PRIMARY KEY,group_id TEXT NOT NULL REFERENCES groups(id),author_id TEXT NOT NULL REFERENCES users(id),value TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS user_photos(photo_key TEXT PRIMARY KEY,mime TEXT NOT NULL,data BLOB NOT NULL,updated_at INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS group_media(id TEXT PRIMARY KEY,group_id TEXT NOT NULL REFERENCES groups(id),author_id TEXT NOT NULL REFERENCES users(id),author_name TEXT NOT NULL,kind TEXT NOT NULL,title TEXT NOT NULL,note TEXT NOT NULL DEFAULT '',filename TEXT NOT NULL,mime TEXT NOT NULL,size INTEGER NOT NULL,storage_name TEXT NOT NULL,created_at INTEGER NOT NULL);`);
 for(const [table,column]of [['events','details'],['memberships','details']])if(!db.prepare(`PRAGMA table_info(${table})`).all().some(x=>x.name===column))db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} TEXT NOT NULL DEFAULT '{}'`);
 if(!db.prepare('PRAGMA table_info(invites)').all().some(x=>x.name==='child_id'))db.exec("ALTER TABLE invites ADD COLUMN child_id TEXT NOT NULL DEFAULT ''");
 if(!db.prepare('PRAGMA table_info(groups)').all().some(x=>x.name==='chat_policy'))db.exec("ALTER TABLE groups ADD COLUMN chat_policy TEXT NOT NULL DEFAULT '{}'");
}
export function sanitizePayPalUrl(raw){
 const s=String(raw||'').trim().slice(0,300);
 if(!s)return '';
 const handleOnly=s.match(/^@?([A-Za-z0-9._-]{2,64})$/);
 if(handleOnly&&!s.includes('.'))return 'https://paypal.me/'+handleOnly[1];
 const withScheme=/^https?:\/\//i.test(s)?s:'https://'+s.replace(/^\/+/,'');
 try{
  const u=new URL(withScheme);
  const h=u.hostname.toLowerCase();
  if(u.protocol!=='https:'&&u.protocol!=='http:')return '';
  if(h==='paypal.me'||h.endsWith('.paypal.me')||h==='paypal.com'||h.endsWith('.paypal.com')||h==='paypal.de'||h.endsWith('.paypal.de')){
   u.protocol='https:';
   return u.href;
  }
 }catch{}
 return '';
}
export function getWorkspaceState(db,user){
 user=db.prepare('SELECT id,name,email,base_role FROM users WHERE id=?').get(user.id)||user;
 const photoUrlFor=key=>{if(!key)return '';const row=db.prepare('SELECT updated_at FROM user_photos WHERE photo_key=?').get(key);return row?`/api/photo/${encodeURIComponent(key)}?v=${row.updated_at}`:''};
 const own=db.prepare('SELECT * FROM groups WHERE owner_id=?').all(user.id),member=db.prepare('SELECT m.*,g.name as group_name,g.owner_id,g.chat_policy,u.name as coach FROM memberships m JOIN groups g ON m.group_id=g.id JOIN users u ON u.id=g.owner_id WHERE m.user_id=?').all(user.id);
 const role=user.base_role==='coach'?'teacher':member.some(m=>m.role==='assistant')?'assistant':member.some(m=>m.role==='parent')?'parent':'student';
 const groupRows=role==='teacher'?own:member.map(m=>({id:m.group_id,name:m.group_name,owner_id:m.owner_id,chat_policy:m.chat_policy}));
 const groups=[...new Map(groupRows.map(g=>[g.id,g])).values()];
 const prefs=json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(user.id)?.value);
 const allowedIds=new Set(groups.map(g=>g.id));
 const groupRoster=(role==='teacher'||role==='assistant')?groups.flatMap(g=>db.prepare('SELECT m.*,u.name,u.email FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=?').all(g.id)):[];
 const members=role==='teacher'?groupRoster:member.map(m=>({...m,name:user.name,email:user.email}));
 const rosterMembers=(role==='teacher'||role==='assistant')?groupRoster:members;
 const assistants=members.filter(m=>m.role==='assistant'&&allowedIds.has(m.group_id)).map(m=>({id:m.id,name:m.name,userId:m.user_id,email:(role==='teacher'&&m.email&&!String(m.email).endsWith('@invite.local'))?m.email:'',groupId:m.group_id,photoKey:'assistant-'+m.user_id,photoUrl:photoUrlFor('assistant-'+m.user_id),permissions:json(m.permissions),joinedDemo:true,status:'joined'}));
 const phoneAllowedGroups=role==='teacher'?allowedIds:role==='assistant'?new Set(assistants.filter(a=>a.userId===user.id&&a.permissions?.viewParentPhones).map(a=>a.groupId)):new Set();
 const rawParentRows=rosterMembers.filter(m=>m.role==='parent'&&allowedIds.has(m.group_id)).map(m=>{
  const details=json(m.details),visible=m.user_id===user.id||details.shareBirthday;
  const parentPrefs=json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(m.user_id)?.value).parentProfile||{};
  const resolvedParentName=[parentPrefs.firstName,parentPrefs.lastName].filter(Boolean).join(' ').trim()||m.name;
  const canSeePhone=role==='teacher'||m.user_id===user.id||phoneAllowedGroups.has(m.group_id);
  const resolvedParentPhone=canSeePhone?text(parentPrefs.phone,40):'';
  const resolvedParentPhone2=canSeePhone?text(parentPrefs.phone2,40):'';
  const resolvedParentPhone2Label=canSeePhone&&resolvedParentPhone2?text(parentPrefs.phone2Label,60):'';
  const resolvedParentEmail=m.email&&!String(m.email).endsWith('@invite.local')?m.email:'';
  const groupObj=groups.find(g=>g.id===m.group_id);
  const canonicalId=details.linkedFrom||m.id;
  let rootChildId=details.sameChildOf||'';
  if(!rootChildId&&details.linkedFrom){
   const lr=db.prepare('SELECT details FROM memberships WHERE id=?').get(details.linkedFrom);
   rootChildId=json(lr?.details).sameChildOf||details.linkedFrom;
  }
  if(!rootChildId)rootChildId=canonicalId;
  const cu=(role==='parent')?db.prepare('SELECT id FROM users WHERE email=?').get('child-'+rootChildId+'@invite.local'):null;
  const cPrefs=cu?json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(cu.id)?.value):{};
  const canonDetRow=(canonicalId!==m.id)?db.prepare('SELECT details FROM memberships WHERE id=?').get(canonicalId):null;
  const canonDet=canonDetRow?json(canonDetRow.details):details;
  const childPerms=normalizeChildPermissions(canonDet.childPermissions??details.childPermissions);
  const photoKey='child-'+canonicalId;
  const canSeeChildPhoto=(role==='parent'&&m.user_id===user.id)||childPerms.showPhoto;
  const cParts=String(m.child||'').trim().split(/\s+/).filter(Boolean);
  const resolvedChildFirst=details.firstName||(cParts.length>=2?cParts.slice(0,-1).join(' '):(cParts[0]||m.child));
  const resolvedChildLast=details.lastName||(cParts.length>=2?cParts[cParts.length-1]:'');
  return{
   id:'child-'+m.id,canonicalKey:'child-'+canonicalId,sameChildKey:details.sameChildOf||canonicalId,photoKey,photoUrl:canSeeChildPhoto?photoUrlFor(photoKey):'',
   name:m.child,parentName:resolvedParentName,
   parentPhone:resolvedParentPhone,
   parentPhone2:resolvedParentPhone2,
   parentPhone2Label:resolvedParentPhone2Label,
   parentEmail:resolvedParentEmail,
   parentContacts:[{name:resolvedParentName,firstName:parentPrefs.firstName||'',lastName:parentPrefs.lastName||'',phone:resolvedParentPhone,phone2:resolvedParentPhone2,phone2Label:resolvedParentPhone2Label,email:resolvedParentEmail}],
   group:m.group_id,groupName:groupObj?.name||'',
   groupIds:[m.group_id],groupList:groupObj?[{id:m.group_id,name:groupObj.name}]:[],
   coachId:groupObj?.owner_id,
   coachName:db.prepare('SELECT name FROM users WHERE id=?').get(groupObj?.owner_id)?.name||'',
   firstName:resolvedChildFirst,lastName:resolvedChildLast,
   birthDate:visible?details.birthDate||'':'',ageYears:computeAgeYears(details.birthDate),shareBirthday:!!details.shareBirthday,
   shareBirthdayGroup:!!details.shareBirthdayGroup,
   ...(role==='parent'?{phoneConnected:Boolean(cu),hasPassword:Boolean(cPrefs.childPasswordSet),childPassword:cPrefs.childPasswordSet?decryptChildPassword(db,cPrefs.childPasswordEnc||''):'',childPermissions:childPerms,loginName:[details.firstName,details.lastName].filter(Boolean).join(' ').trim()||m.child}:{}),
   kind:'child'
  };
 });
 let parentChildrenRows=rawParentRows;
 if(role==='teacher'||role==='assistant'){
  const merged=new Map();
  for(const row of rawParentRows){
   const key=row.group+':'+row.canonicalKey;
   if(!merged.has(key)){
    merged.set(key,{...row,id:row.canonicalKey,parentContacts:[...row.parentContacts]});
   }else{
    const cur=merged.get(key);
    if(row.parentName&&!cur.parentName.split(', ').includes(row.parentName))cur.parentName=[cur.parentName,row.parentName].filter(Boolean).join(', ');
    if(row.parentPhone&&!cur.parentPhone.split(', ').includes(row.parentPhone))cur.parentPhone=[cur.parentPhone,row.parentPhone].filter(Boolean).join(', ');
    if(row.parentPhone2&&!cur.parentPhone2.split(', ').includes(row.parentPhone2))cur.parentPhone2=[cur.parentPhone2,row.parentPhone2].filter(Boolean).join(', ');
    if(row.parentPhone2Label&&!cur.parentPhone2Label)cur.parentPhone2Label=row.parentPhone2Label;
    if(row.parentEmail&&!cur.parentEmail.split(', ').includes(row.parentEmail))cur.parentEmail=[cur.parentEmail,row.parentEmail].filter(Boolean).join(', ');
    const pc=row.parentContacts[0];
    if(pc&&!cur.parentContacts.some(x=>(pc.email&&x.email===pc.email)||(!pc.email&&x.name===pc.name)))cur.parentContacts.push(pc);
   }
  }
  const bySameNames=new Map(),bySameIds=new Map();
  for(const item of merged.values()){
   const sk=item.sameChildKey;
   if(!bySameNames.has(sk))bySameNames.set(sk,[]);
   if(!bySameIds.has(sk))bySameIds.set(sk,[]);
   if(item.groupName&&!bySameNames.get(sk).includes(item.groupName))bySameNames.get(sk).push(item.groupName);
   if(item.group&&!bySameIds.get(sk).includes(item.group))bySameIds.get(sk).push(item.group);
  }
  parentChildrenRows=[...merged.values()].map(item=>({...item,allGroupNames:bySameNames.get(item.sameChildKey)||[item.groupName].filter(Boolean),allGroupIds:bySameIds.get(item.sameChildKey)||[item.group].filter(Boolean)}));
 }else if(role==='parent'){
  const merged=new Map();
  for(const row of rawParentRows){
   const sk=row.sameChildKey;
   if(!merged.has(sk)){
    merged.set(sk,{...row,groupIds:[...row.groupIds],groupList:[...row.groupList],canonicalKeys:[row.canonicalKey],canonicalByGroup:{[row.group]:row.canonicalKey}});
   }else{
    const cur=merged.get(sk);
    cur.canonicalByGroup[row.group]=row.canonicalKey;
    if(!cur.groupIds.includes(row.group)){
     cur.groupIds.push(row.group);
     cur.groupList.push({id:row.group,name:row.groupName});
     cur.groupName=cur.groupList.map(g=>g.name).filter(Boolean).join(' · ');
    }
    if(!cur.canonicalKeys.includes(row.canonicalKey))cur.canonicalKeys.push(row.canonicalKey);
    if(!cur.photoUrl&&row.photoUrl)cur.photoUrl=row.photoUrl;
   }
  }
  parentChildrenRows=[...merged.values()];
 }
 const parentMergedMeta=role==='parent'?parentChildrenRows:[];
 const linkedParentIds=new Set();
 for(const c of parentChildrenRows){
  linkedParentIds.add(c.id);
  if(c.sameChildKey)linkedParentIds.add('child-'+c.sameChildKey);
 }
 parentChildrenRows=parentChildrenRows.map(({canonicalKey,sameChildKey,canonicalKeys,canonicalByGroup,...rest})=>rest);
 const rawStandalone=(role==='teacher'||role==='assistant')?rosterMembers.filter(m=>m.role==='student'&&allowedIds.has(m.group_id)).filter(m=>{
  const match=String(m.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/);
  return !(match&&linkedParentIds.has('child-'+match[1]));
 }):[];
 const stuGroupsByUser=new Map(),stuGroupIdsByUser=new Map();
 for(const m of rawStandalone){
  const gObj=groups.find(g=>g.id===m.group_id);
  if(!stuGroupsByUser.has(m.user_id))stuGroupsByUser.set(m.user_id,[]);
  if(!stuGroupIdsByUser.has(m.user_id))stuGroupIdsByUser.set(m.user_id,[]);
  if(gObj?.name&&!stuGroupsByUser.get(m.user_id).includes(gObj.name))stuGroupsByUser.get(m.user_id).push(gObj.name);
  if(m.group_id&&!stuGroupIdsByUser.get(m.user_id).includes(m.group_id))stuGroupIdsByUser.get(m.user_id).push(m.group_id);
 }
 const standaloneStudentRows=rawStandalone.map(m=>{
  const groupObj=groups.find(g=>g.id===m.group_id);
  const photoKey='student-'+m.user_id;
  const stuPrefs=json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(m.user_id)?.value)?.studentProfile||{};
  const sParts=String(m.name||'').trim().split(/\s+/).filter(Boolean);
  const stuFirst=stuPrefs.firstName||(sParts.length>=2?sParts.slice(0,-1).join(' '):(sParts[0]||m.name));
  const stuLast=stuPrefs.lastName||(sParts.length>=2?sParts[sParts.length-1]:'');
  return{
   id:'student-'+m.id,photoKey,photoUrl:photoUrlFor(photoKey),
   name:m.name,parentName:'',parentEmail:m.email&&!String(m.email).endsWith('@invite.local')?m.email:'',
   group:m.group_id,groupName:groupObj?.name||'',
   allGroupNames:stuGroupsByUser.get(m.user_id)||[groupObj?.name].filter(Boolean),
   allGroupIds:stuGroupIdsByUser.get(m.user_id)||[m.group_id].filter(Boolean),
   coachId:groupObj?.owner_id,
   coachName:db.prepare('SELECT name FROM users WHERE id=?').get(groupObj?.owner_id)?.name||'',
   firstName:stuFirst,lastName:stuLast,birthDate:(role==='teacher'||role==='assistant')?(stuPrefs.birthDate||''):'',ageYears:computeAgeYears(stuPrefs.birthDate),shareBirthday:false,
   kind:'student'
  };
 });
 const children=[...parentChildrenRows,...standaloneStudentRows];
 const coachId=role==='teacher'?user.id:groups[0]?.owner_id||'';
 const coachPhotoKey=coachId?'coach-'+coachId:'';
 const coachPhotoUrl=photoUrlFor(coachPhotoKey);
 const ownerProfile=json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(coachId)?.value).coachProfile||{};
 const baseCoachProfile=role==='teacher'?(prefs.coachProfile||{firstName:user.name,lastName:''}):ownerProfile.shareBirthday?ownerProfile:{firstName:db.prepare('SELECT name FROM users WHERE id=?').get(coachId)?.name||''};
 const coachProfile={...baseCoachProfile,photoKey:coachPhotoKey,photoUrl:coachPhotoUrl};
 const rawEvents=groups.flatMap(g=>db.prepare('SELECT * FROM events WHERE group_id=? ORDER BY date,start').all(g.id));
 const notes=groups.flatMap(g=>db.prepare('SELECT * FROM annotations WHERE group_id=?').all(g.id));
 const attendanceAllowedGroups=role==='teacher'?allowedIds:role==='assistant'?new Set(assistants.filter(a=>a.userId===user.id&&a.permissions?.manageAttendance).map(a=>a.groupId)):new Set();
 const attendanceRecords=attendanceAllowedGroups.size?notes.filter(n=>n.kind==='attendance'&&attendanceAllowedGroups.has(n.group_id)).map(n=>({...json(n.value),id:n.id,group:n.group_id})):[];
 const childAttendance={},childAttendanceByDate={};
 let studentAttendance=null,studentAttendanceByDate={};
 if(role==='parent'){
  const attNotes=notes.filter(n=>n.kind==='attendance').map(n=>({...json(n.value),group:n.group_id}));
  for(const row of parentMergedMeta){
   const gSet=new Set(row.groupIds||[row.group]);
   const cKeys=row.canonicalKeys||[row.canonicalKey];
   const gNotes=attNotes.filter(n=>gSet.has(n.group)&&n.date).sort((a,b)=>(b.updatedAt||b.date).localeCompare(a.updatedAt||a.date));
   if(gNotes.length){
    const latest=gNotes[0];
    const present=cKeys.some(k=>Boolean(latest.entries?.[k]));
    childAttendance[row.id]={date:latest.date,present,updatedBy:latest.updatedBy||'',updatedAt:latest.updatedAt||''};
    childAttendanceByDate[row.id]=Object.fromEntries(gNotes.slice(0,15).map(n=>[n.date,cKeys.some(k=>Boolean(n.entries?.[k]))]));
   }
  }
 }else if(role==='student'&&groups.length){
  const linkedMatch=String(user.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/);
  const stuAttKeys=[];
  var stuKeysByGroup=new Map();
  if(linkedMatch){
   const rootId=linkedMatch[1];
   stuAttKeys.push('child-'+rootId);
   for(const g of groups){
    const gKeys=['child-'+rootId];
    for(const pm of db.prepare("SELECT id,details FROM memberships WHERE group_id=? AND role='parent'").all(g.id)){
     const pd=json(pm.details);
     if(pm.id===rootId||pd.sameChildOf===rootId){
      const ck='child-'+(pd.linkedFrom||pm.id);
      if(!stuAttKeys.includes(ck))stuAttKeys.push(ck);
      if(!gKeys.includes(ck))gKeys.push(ck);
     }
    }
    stuKeysByGroup.set(g.id,gKeys);
   }
  }else{
   for(const sm of member.filter(m=>m.role==='student'&&allowedIds.has(m.group_id))){
    const sk='student-'+sm.id;
    stuAttKeys.push(sk);
    const list=stuKeysByGroup.get(sm.group_id)||[];
    if(!list.includes(sk))list.push(sk);
    stuKeysByGroup.set(sm.group_id,list);
   }
  }
  if(stuAttKeys.length){
   const gNotes=notes.filter(n=>n.kind==='attendance'&&allowedIds.has(n.group_id)).map(n=>({...json(n.value),group:n.group_id})).filter(n=>n.date).sort((a,b)=>(b.updatedAt||b.date).localeCompare(a.updatedAt||a.date));
   if(gNotes.length){
    const latest=gNotes[0];
    studentAttendance={date:latest.date,present:stuAttKeys.some(k=>Boolean(latest.entries?.[k])),updatedBy:latest.updatedBy||'',updatedAt:latest.updatedAt||''};
    studentAttendanceByDate=Object.fromEntries(gNotes.slice(0,15).map(n=>[n.date,stuAttKeys.some(k=>Boolean(n.entries?.[k]))]));
   }
  }
 }
 const linkedChildRawMatch=role==='student'?String(user.email||'').match(/^child-([a-zA-Z0-9_-]+)@invite\.local$/):null;
 const rootParentRowForStu=linkedChildRawMatch?db.prepare('SELECT child,details FROM memberships WHERE id=?').get(linkedChildRawMatch[1]):null;
 const rootDetForStu=rootParentRowForStu?json(rootParentRowForStu.details):{};
 const linkedChildAgeYears=linkedChildRawMatch?computeAgeYears(rootDetForStu.birthDate):null;
 const isGraduatedAdultStudent=Boolean(linkedChildRawMatch&&linkedChildAgeYears!==null&&linkedChildAgeYears>=18);
 const isLinkedChildAccount=Boolean(linkedChildRawMatch&&!isGraduatedAdultStudent);
 const linkedChildPerms=isLinkedChildAccount?getLinkedChildPermissions(db,user):null;
 const events=rawEvents.map(e=>{
  const det=json(e.details);
  const absMap=det.absences&&typeof det.absences==='object'&&!Array.isArray(det.absences)?det.absences:{};
  const {absences:_omitAbs,...cleanDet}=det;
  const baseEv={...cleanDet,id:e.id,group:e.group_id,title:e.title,type:e.type,date:e.date,time:e.start,endTime:e.end,gather:det.gather||e.start,createdByAssistantId:assistants.find(a=>a.userId===e.author_id&&a.groupId===e.group_id)?.id,serverAuthorId:e.author_id};
  if(role==='teacher'||role==='assistant')return{...baseEv,absences:absMap};
  let myAbsenceTargets=[];
  if(role==='parent'){
   const matchingKids=parentMergedMeta.filter(r=>(r.groupIds||[r.group]).includes(e.group_id));
   myAbsenceTargets=matchingKids.map(r=>{
    const k=r.canonicalByGroup?.[e.group_id]||r.canonicalKey;
    const info=absMap[k]||null;
    const fullChildName=[r.firstName,r.lastName].filter(Boolean).join(' ').trim()||r.name;
    return{memberKey:k,childId:r.id,name:fullChildName,absent:info?.status==='absent',reason:info?.reason||'',updatedAt:info?.updatedAt||'',reportedBy:info?.reportedBy||''};
   });
  }else if(role==='student'&&typeof stuKeysByGroup!=='undefined'){
   const keys=stuKeysByGroup.get(e.group_id)||[];
   const hitKey=keys.find(k=>absMap[k]?.status==='absent')||keys[0]||'';
   if(hitKey){
    const info=absMap[hitKey]||null;
    myAbsenceTargets=[{memberKey:hitKey,childId:user.id,name:user.name,readonly:isLinkedChildAccount&&!linkedChildPerms?.allowAbsence,absent:info?.status==='absent',reason:info?.reason||'',updatedAt:info?.updatedAt||'',reportedBy:info?.reportedBy||''}];
   }
  }
  return{...baseEv,myAbsenceTargets};
 });
 const groupStaff=Object.fromEntries(groups.map(g=>{
  const ownerRow=db.prepare('SELECT id,name FROM users WHERE id=?').get(g.owner_id);
  const ownerP=json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(g.owner_id)?.value).coachProfile||{};
  const ownerName=[ownerP.firstName,ownerP.lastName].filter(Boolean).join(' ').trim()||ownerRow?.name||'';
  const staff=[{role:'teacher',id:g.owner_id,name:ownerName,photoUrl:photoUrlFor('coach-'+g.owner_id)}];
  const seenA=new Set();
  for(const a of db.prepare("SELECT u.id,u.name FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=? AND m.role='assistant'").all(g.id)){
   if(seenA.has(a.id))continue;seenA.add(a.id);
   staff.push({role:'assistant',id:a.id,name:a.name,photoUrl:photoUrlFor('assistant-'+a.id)});
  }
  return[g.id,staff];
 }));
 const groupArchives=role==='teacher'?Object.fromEntries(groups.map(g=>[g.id,notes.filter(n=>n.kind==='archive'&&n.group_id===g.id).map(n=>{const v=json(n.value);return{id:n.id,name:v.name||'',kind:v.kind||'',archivedAt:v.archivedAt||'',photoUrl:photoUrlFor(v.photoKey)}})])):{};
 const validLead=n=>Number.isInteger(n)&&n>=1&&n<=10080;
 const validQuietHHMM=(v,fb)=>(typeof v==='string'&&/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(v.trim())?v.trim():fb);
 const rawRem=prefs.reminderSettings&&typeof prefs.reminderSettings==='object'?prefs.reminderSettings:{};
 const reminderSettings={notifyNewEvents:true,leadMinutes:Array.isArray(rawRem.leadMinutes)?[...new Set(rawRem.leadMinutes.map(x=>Math.trunc(Number(x))).filter(validLead))].sort((a,b)=>b-a).slice(0,12):[1440,60],quietHoursEnabled:Boolean(rawRem.quietHoursEnabled),quietStart:validQuietHHMM(rawRem.quietStart,'22:00'),quietEnd:validQuietHHMM(rawRem.quietEnd,'07:00'),timeZone:text(rawRem.timeZone,64)||'',tzOffsetMin:Number.isFinite(Number(rawRem.tzOffsetMin))?Math.max(-840,Math.min(840,Math.trunc(Number(rawRem.tzOffsetMin)))):0};
 const seenEventAlerts=prefs.seenEventAlerts&&typeof prefs.seenEventAlerts==='object'&&!Array.isArray(prefs.seenEventAlerts)?prefs.seenEventAlerts:{};
 const ownerPrefsCache=new Map();
 const getOwnerPrefs=uid=>{
  if(!uid)return{};
  if(!ownerPrefsCache.has(uid))ownerPrefsCache.set(uid,json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(uid)?.value));
  return ownerPrefsCache.get(uid);
 };
 const resolvedGroupPayPal={};
 const myPPMap=prefs.groupPayPalUrls&&typeof prefs.groupPayPalUrls==='object'&&!Array.isArray(prefs.groupPayPalUrls)?prefs.groupPayPalUrls:{};
 const myDefaultPP=sanitizePayPalUrl(prefs.defaultPayPalUrl||'');
 if(role==='teacher'||role==='assistant'){
  for(const g of groups){
   const hasExplicit=Object.hasOwn(myPPMap,g.id);
   const gp=sanitizePayPalUrl(hasExplicit?myPPMap[g.id]:myDefaultPP);
   if(gp)resolvedGroupPayPal[g.id]=gp;
  }
 }
 const groupPayPalUrls=(role==='teacher'||role==='assistant')?resolvedGroupPayPal:{};
 const defaultPayPalUrl=(role==='teacher'||role==='assistant')?(myDefaultPP||resolvedGroupPayPal[groups[0]?.id]||''):'';
 const isLinkedChildStudent=isLinkedChildAccount;
 const userRowCache=new Map();
 const getUserRow=uid=>{
  if(!uid)return null;
  if(!userRowCache.has(uid))userRowCache.set(uid,db.prepare('SELECT id,name,email,base_role FROM users WHERE id=?').get(uid)||null);
  return userRowCache.get(uid);
 };
 const paymentReminders=isLinkedChildStudent?[]:notes.filter(n=>n.kind==='payment').map(n=>{
  const val=json(n.value);
  const paidEntries=val.paidEntries&&typeof val.paidEntries==='object'&&!Array.isArray(val.paidEntries)?val.paidEntries:{};
  const claimedEntries=val.claimedEntries&&typeof val.claimedEntries==='object'&&!Array.isArray(val.claimedEntries)?val.claimedEntries:{};
  const gOwnerId=groups.find(g=>g.id===n.group_id)?.owner_id||'';
  const authorId=n.author_id||gOwnerId;
  const authorPrefs=getOwnerPrefs(authorId);
  const authorMap=authorPrefs.groupPayPalUrls&&typeof authorPrefs.groupPayPalUrls==='object'&&!Array.isArray(authorPrefs.groupPayPalUrls)?authorPrefs.groupPayPalUrls:{};
  const authorFallbackPP=sanitizePayPalUrl(Object.hasOwn(authorMap,n.group_id)?authorMap[n.group_id]:(authorPrefs.defaultPayPalUrl||''));
  const cleanPayPal=sanitizePayPalUrl(val.paypalUrl||authorFallbackPP||'');
  const authorCP=authorPrefs.coachProfile||{};
  const authorName=([authorCP.lastName,authorCP.firstName].filter(Boolean).join(' ').trim())||getUserRow(authorId)?.name||text(val.authorName,120)||'';
  const isMine=Boolean(authorId&&authorId===user.id);
  if(role==='teacher'||role==='assistant')return{...val,paypalUrl:cleanPayPal,id:n.id,group:n.group_id,authorId,authorName,isMine,paidEntries,claimedEntries};
  const {paidEntries:_omit,claimedEntries:_omitC,...publicVal}=val;
  let paidForMe=false,paidAt='',paidBy='',myTargets=[];
  if(role==='parent'){
   const matchingKids=parentMergedMeta.filter(r=>(r.groupIds||[r.group]).includes(n.group_id));
   if(matchingKids.length){
    myTargets=matchingKids.map(r=>{
     const k=r.canonicalByGroup?.[n.group_id]||r.canonicalKey;
     const pInfo=paidEntries[k]||null;
     const cInfo=!pInfo?.paid?(claimedEntries[k]||null):null;
     const fullChildName=[r.firstName,r.lastName].filter(Boolean).join(' ').trim()||r.name;
     return{memberKey:k,childId:r.id,name:fullChildName,paid:Boolean(pInfo?.paid),paidAt:pInfo?.paidAt||'',paidBy:pInfo?.markedBy||'',claimStatus:pInfo?.paid?'paid':(cInfo?.status||'unpaid'),claimedAt:cInfo?.claimedAt||'',rejectedAt:cInfo?.rejectedAt||''};
    });
    if(myTargets.every(t=>t.paid)){
     paidForMe=true;
     const last=[...myTargets].sort((a,b)=>String(b.paidAt||'').localeCompare(String(a.paidAt||'')))[0];
     paidAt=last?.paidAt||'';paidBy=last?.paidBy||'';
    }
   }
  }else if(role==='student'&&typeof stuKeysByGroup!=='undefined'){
   const keys=stuKeysByGroup.get(n.group_id)||[];
   const hitKey=keys.find(k=>paidEntries[k]?.paid)||keys[0]||'';
   const pInfo=hitKey?(paidEntries[hitKey]||null):null;
   const cInfo=(!pInfo?.paid&&hitKey)?(claimedEntries[hitKey]||null):null;
   if(pInfo?.paid){paidForMe=true;paidAt=pInfo.paidAt||'';paidBy=pInfo.markedBy||''}
   if(hitKey){
    myTargets=[{memberKey:hitKey,childId:user.id,name:user.name,paid:Boolean(pInfo?.paid),paidAt:pInfo?.paidAt||'',paidBy:pInfo?.markedBy||'',claimStatus:pInfo?.paid?'paid':(cInfo?.status||'unpaid'),claimedAt:cInfo?.claimedAt||'',rejectedAt:cInfo?.rejectedAt||''}];
   }
  }
  const claimStatusForMe=paidForMe?'paid':myTargets.some(t=>t.claimStatus==='claimed')?'claimed':myTargets.some(t=>t.claimStatus==='rejected')?'rejected':'unpaid';
  return{...publicVal,paypalUrl:cleanPayPal,id:n.id,group:n.group_id,authorId,authorName,isMine:false,paidForMe,paidAt,paidBy,claimStatusForMe,myTargets};
 });
 const rawGroupMedia=groups.flatMap(g=>db.prepare('SELECT * FROM group_media WHERE group_id=? ORDER BY created_at DESC').all(g.id));
 const chatReadAt=prefs.chatReadAt&&typeof prefs.chatReadAt==='object'&&!Array.isArray(prefs.chatReadAt)?prefs.chatReadAt:{};
 const groupChatCaps=Object.fromEntries(groups.map(g=>{
  if(linkedChildPerms&&!linkedChildPerms.allowChat)return[g.id,{chat:false,photo:false,files:false,voice:false}];
  const pol=normalizeChatPolicy(json(g.chat_policy));
  const effRole=(role==='teacher'||g.owner_id===user.id)?'coach':role;
  return[g.id,effectiveChatCaps(pol,effRole,user.id)];
 }));
 const groupChatPolicies={};
 const groupChatMembers={};
 const groupByIdMap=new Map(groups.map(g=>[g.id,g]));
 const fullCandidatesByGroup=new Map(groups.map(g=>[g.id,buildGroupChatCandidates(db,g.id,g.owner_id,{includeOwner:true})]));
 const ownSpecsByGroup=new Map(groups.map(g=>[g.id,new Set(viewerOwnChatSpecs(db,g.id,user))]));
 const groupChatCandidates=Object.fromEntries(groups.map(g=>[g.id,filterCandidatesForRole(fullCandidatesByGroup.get(g.id)||[],role,ownSpecsByGroup.get(g.id))]));
 const groupChatAuthorPhotos=Object.fromEntries(groups.map(g=>{
  const map={};
  for(const c of (fullCandidatesByGroup.get(g.id)||[])){
   if(c.userId&&c.photoUrl)map[c.userId]=c.photoUrl;
  }
  return[g.id,map];
 }));
 const groupChats=notes.filter(n=>n.kind==='chatroom').filter(n=>{
  const g=groupByIdMap.get(n.group_id);
  return Boolean(g&&isUserInChatRoom(db,g.id,g.owner_id,json(n.value),user));
 }).map(n=>{
  const val=json(n.value);
  const cands=fullCandidatesByGroup.get(n.group_id)||[];
  const candBySpec=new Map(cands.map(c=>[c.spec,c]));
  const mySpecs=ownSpecsByGroup.get(n.group_id)||new Set();
  const cleanSpecs=(Array.isArray(val.memberSpecs)?val.memberSpecs:[]).filter(s=>candBySpec.has(s));
  const creatorUser=val.createdBy?getUserRow(val.createdBy):null;
  const creatorSpecs=creatorUser?viewerOwnChatSpecs(db,n.group_id,creatorUser).filter(s=>candBySpec.has(s)):(val.createdBy&&candBySpec.has('user:'+val.createdBy)?['user:'+val.createdBy]:[]);
  const allDisplaySpecs=[...new Set([...creatorSpecs,...cleanSpecs])];
  const peerCands=allDisplaySpecs.filter(s=>!mySpecs.has(s)).map(s=>candBySpec.get(s)).filter(Boolean);
  const peerNames=peerCands.map(c=>c.name||'').filter(Boolean);
  let resolvedTitle=text(val.title,100)||'Чат';
  if(val.autoTitle&&peerNames.length){
   resolvedTitle=peerNames.slice(0,4).join(', ')+(peerNames.length>4?'…':'');
  }
  const singlePeer=peerCands.length===1?peerCands[0]:null;
  const peerPhotoUrl=singlePeer?(singlePeer.photoUrl||''):'';
  const peerName=singlePeer?(singlePeer.name||resolvedTitle):'';
  const peerUserId=singlePeer?(singlePeer.userId||''):'';
  const myBlockedIdsForRoom=new Set(getUserBlockedIds(db,user.id));
  const peerBlocked=Boolean(peerUserId&&myBlockedIdsForRoom.has(peerUserId));
  const roomPeers=peerCands.filter(c=>c.userId&&c.userId!==user.id).map(c=>({userId:c.userId,name:c.name||resolvedTitle,blocked:myBlockedIdsForRoom.has(c.userId)}));
  const canStaffView=(role==='teacher'||role==='assistant');
  const creatorId=val.createdBy||n.author_id||'';
  const isDirectBool=Boolean(val.isDirect);
  const chatPhotoKey=!isDirectBool?('chatphoto-'+n.id):'';
  const chatPhotoUrl=chatPhotoKey?photoUrlFor(chatPhotoKey):'';
  const canEditPhoto=!isDirectBool&&Boolean(creatorId&&creatorId===user.id)&&!(linkedChildPerms&&!linkedChildPerms.allowChat);
  const canDeleteRoom=(role==='teacher'||role==='assistant'||creatorId===user.id);
  const canPinRoom=(role==='teacher'||role==='assistant'||creatorId===user.id)&&!(linkedChildPerms&&!linkedChildPerms.allowChat);
  const pinnedMessageId=text(val.pinnedMessageId,150);
  const memberNames=cleanSpecs.map(s=>candBySpec.get(s)?.name||'').filter(Boolean);
  return{id:n.id,group:n.group_id,title:resolvedTitle,rawTitle:text(val.title,100),isDirect:isDirectBool,autoTitle:Boolean(val.autoTitle),photoKey:chatPhotoKey,photoUrl:chatPhotoUrl,canEditPhoto,creatorId,peerPhotoUrl,peerName,peerUserId,peerBlocked,roomPeers,canEdit:true,canDelete:canDeleteRoom,canPin:canPinRoom,pinnedMessageId,memberCount:cleanSpecs.length,memberSpecs:cleanSpecs,memberNames:canStaffView?memberNames:peerNames,createdAt:val.createdAt||'',updatedAt:val.updatedAt||val.createdAt||''};
 });
 const myBlockedSet=new Set(getUserBlockedIds(db,user.id));
 const blockedUsers=[...myBlockedSet].map(uid=>({id:uid,name:getUserRow(uid)?.name||'Пользователь'}));
 const accessibleChatRoomIds=new Set(groupChats.map(c=>c.id));
 const accessibleChatTitleById=new Map(groupChats.map(c=>[c.id,c.title]));
 const maxForeignMsgTsByKey=new Map();
 for(const n of notes){
  if(n.kind!=='message'||!n.author_id||n.author_id===user.id||myBlockedSet.has(n.author_id))continue;
  const mv=json(n.value);
  const k=mv.chatId||n.group_id;
  if(!k)continue;
  const ts=Date.parse(mv.createdAt||mv.date||'')||0;
  if(ts>(maxForeignMsgTsByKey.get(k)||0))maxForeignMsgTsByKey.set(k,ts);
 }
 const chatPeerReceipts={};
 for(const g of groups){
  const peerUids=new Set();
  if(g.owner_id&&g.owner_id!==user.id&&!myBlockedSet.has(g.owner_id))peerUids.add(g.owner_id);
  for(const r of db.prepare('SELECT user_id FROM memberships WHERE group_id=?').all(g.id)){
   if(r.user_id&&r.user_id!==user.id&&!myBlockedSet.has(r.user_id))peerUids.add(r.user_id);
  }
  let maxDel=0,maxRead=maxForeignMsgTsByKey.get(g.id)||0;
  for(const uid of peerUids){
   const up=getOwnerPrefs(uid);
   const ur=up.chatReadAt&&typeof up.chatReadAt==='object'&&!Array.isArray(up.chatReadAt)?up.chatReadAt:{};
   const ud=up.chatDeliveredAt&&typeof up.chatDeliveredAt==='object'&&!Array.isArray(up.chatDeliveredAt)?up.chatDeliveredAt:{};
   const rTs=Number(ur[g.id]||0);
   const dTs=Math.max(rTs,Number(ud[g.id]||0),Number(ud.__all__||0));
   if(rTs>maxRead)maxRead=rTs;
   if(dTs>maxDel)maxDel=dTs;
  }
  if(maxRead>maxDel)maxDel=maxRead;
  chatPeerReceipts[g.id]={deliveredAt:maxDel,readAt:maxRead};
 }
 for(const n of notes){
  if(n.kind!=='chatroom'||!accessibleChatRoomIds.has(n.id))continue;
  const g=groupByIdMap.get(n.group_id);
  if(!g)continue;
  const rv=json(n.value);
  const peerUids=resolveChatRoomUserIds(db,g.id,g.owner_id,rv.memberSpecs,rv).filter(uid=>uid&&uid!==user.id&&!myBlockedSet.has(uid));
  let maxDel=0,maxRead=maxForeignMsgTsByKey.get(n.id)||0;
  for(const uid of peerUids){
   const up=getOwnerPrefs(uid);
   const ur=up.chatReadAt&&typeof up.chatReadAt==='object'&&!Array.isArray(up.chatReadAt)?up.chatReadAt:{};
   const ud=up.chatDeliveredAt&&typeof up.chatDeliveredAt==='object'&&!Array.isArray(up.chatDeliveredAt)?up.chatDeliveredAt:{};
   const rTs=Number(ur[n.id]||0);
   const dTs=Math.max(rTs,Number(ud[n.id]||0),Number(ud.__all__||0));
   if(rTs>maxRead)maxRead=rTs;
   if(dTs>maxDel)maxDel=dTs;
  }
  if(maxRead>maxDel)maxDel=maxRead;
  chatPeerReceipts[n.id]={deliveredAt:maxDel,readAt:maxRead};
 }
 const mediaChatMap=new Map();
 const mediaThumbMap=new Map();
 const mediaMsgVisibility=new Map();
 for(const n of notes){
  if(n.kind!=='message')continue;
  const mv=json(n.value);
  if(mv.mediaId){
   if(mv.chatId)mediaChatMap.set(mv.mediaId,mv.chatId);
   if(typeof mv.thumb==='string'&&mv.thumb.startsWith('data:image/'))mediaThumbMap.set(mv.mediaId,mv.thumb);
   const delForMe=(Array.isArray(mv.deletedFor)&&mv.deletedFor.includes(user.id))||Boolean(n.author_id&&myBlockedSet.has(n.author_id));
   const prevVis=mediaMsgVisibility.get(mv.mediaId);
   mediaMsgVisibility.set(mv.mediaId,prevVis===true||!delForMe);
  }
 }
 const groupMedia=rawGroupMedia.filter(m=>{
  if(m.author_id&&myBlockedSet.has(m.author_id))return false;
  if(mediaMsgVisibility.get(m.id)===false)return false;
  const cid=mediaChatMap.get(m.id)||'';
  if(cid)return accessibleChatRoomIds.has(cid);
  return true;
 }).map(m=>{
  const cid=mediaChatMap.get(m.id)||'';
  const thumb=mediaThumbMap.get(m.id)||'';
  return{id:m.id,group:m.group_id,authorId:m.author_id,authorName:m.author_name,kind:m.kind,title:m.title,note:m.note,filename:m.filename,mime:m.mime,size:m.size,createdAt:m.created_at,chatId:cid,chatTitle:cid?(accessibleChatTitleById.get(cid)||''):'',...(thumb?{thumb}:{}),url:'/api/media/'+encodeURIComponent(m.id)};
 });
 const visibleMessageNotes=notes.filter(n=>{
  if(n.kind!=='message')return false;
  if(n.author_id&&myBlockedSet.has(n.author_id))return false;
  const mv=json(n.value);
  if(Array.isArray(mv.deletedFor)&&mv.deletedFor.includes(user.id))return false;
  if(mv.chatId)return accessibleChatRoomIds.has(mv.chatId);
  return true;
 }).map(n=>{
  const {pollEnc,replyEnc,...mv}=json(n.value);
  let poll=null;
  if(typeof pollEnc==='string'&&pollEnc){
   const decPoll=json(decryptStoredText(db,pollEnc),null);
   if(decPoll)poll=hydratePollObject(db,decPoll,fullCandidatesByGroup.get(n.group_id)||[]);
  }
  let replyTo=null;
  if(typeof replyEnc==='string'&&replyEnc){
   const decReply=json(decryptStoredText(db,replyEnc),null);
   if(decReply&&decReply.id)replyTo={id:text(decReply.id,150),author:text(decReply.author,100),text:text(decReply.text,200)};
  }
  const cleanReactions=(mv.reactions&&typeof mv.reactions==='object'&&!Array.isArray(mv.reactions))?Object.fromEntries(Object.entries(mv.reactions).filter(([em,arr])=>ALLOWED_CHAT_REACTION_EMOJIS.has(em)&&Array.isArray(arr)&&arr.length>0).map(([em,arr])=>[em,[...new Set(arr.filter(x=>typeof x==='string'&&x))]])):{};
  return{...mv,reactions:cleanReactions,...(poll?{poll}:{}),...(replyTo?{replyTo}:{}),title:decryptStoredText(db,mv.title),text:decryptStoredText(db,mv.text),id:n.id,group:n.group_id,authorId:n.author_id};
 });
 const visibleNoticesList=notes.filter(n=>n.kind==='notice'&&canUserSeeNotice(role,isLinkedChildAccount,json(n.value))).map(n=>{
  const nv=json(n.value);
  return{...nv,title:decryptStoredText(db,nv.title),text:decryptStoredText(db,nv.text),audiences:normalizeNoticeAudiences(nv.audiences),id:n.id,group:n.group_id,authorId:n.author_id};
 });
 const groupBirthdays=(role==='parent'||isLinkedChildStudent)?Object.fromEntries(groups.map(g=>{
  const byCanon=new Map();
  for(const r of db.prepare("SELECT id,child,details FROM memberships WHERE group_id=? AND role='parent'").all(g.id)){
   const d=json(r.details);
   const canon=d.linkedFrom||r.id;
   if(byCanon.has(canon)&&d.linkedFrom)continue;
   const bd=text(d.birthDate,10);
   if(!d.shareBirthdayGroup||!/^\d{4}-\d{2}-\d{2}$/.test(bd))continue;
   const nm=[d.firstName,d.lastName].filter(Boolean).join(' ').trim()||String(r.child||'').trim();
   if(!nm)continue;
   const cPerms=normalizeChildPermissions(d.childPermissions);
   byCanon.set(canon,{id:'child-'+canon,name:nm,birthDate:bd,photoUrl:cPerms.showPhoto?photoUrlFor('child-'+canon):''});
  }
  const sorted=[...byCanon.values()].sort((a,b)=>a.birthDate.slice(5).localeCompare(b.birthDate.slice(5))||a.name.localeCompare(b.name,'ru',{sensitivity:'base'}));
  return[g.id,sorted];
 })):{};
 const bdayMap=new Map();
 const addBdayEntry=({id:bId,userId:bUid,personKind,name:bName,birthDate:bd,includeYear,photoUrl:pUrl,groupId:gId,groupName:gName})=>{
  if(!bId||!bName||!/^\d{4}-\d{2}-\d{2}$/.test(bd))return;
  if(bUid&&bUid===user.id)return;
  const md=bd.slice(5,10);
  const by=includeYear?Number(bd.slice(0,4)):null;
  if(!bdayMap.has(bId)){
   bdayMap.set(bId,{id:bId,personKind,name:bName,monthDay:md,birthYear:(Number.isInteger(by)&&by>=1900)?by:null,photoUrl:pUrl||'',groupIds:gId?[gId]:[],groupNames:gName?[gName]:[]});
  }else{
   const ex=bdayMap.get(bId);
   if(gId&&!ex.groupIds.includes(gId))ex.groupIds.push(gId);
   if(gName&&!ex.groupNames.includes(gName))ex.groupNames.push(gName);
   if(!ex.photoUrl&&pUrl)ex.photoUrl=pUrl;
   if(ex.birthYear===null&&Number.isInteger(by)&&by>=1900)ex.birthYear=by;
  }
 };
 const isStaffViewer=(role==='teacher'||role==='assistant');
 for(const g of groups){
  const seenCanonInGroup=new Set();
  for(const r of db.prepare("SELECT id,user_id,child,details FROM memberships WHERE group_id=? AND role='parent'").all(g.id)){
   const d=json(r.details);
   const canon=d.linkedFrom||r.id;
   if(seenCanonInGroup.has(canon)&&d.linkedFrom)continue;
   seenCanonInGroup.add(canon);
   const bd=text(d.birthDate,10);
   if(!/^\d{4}-\d{2}-\d{2}$/.test(bd))continue;
   const visibleToViewer=isStaffViewer?Boolean(d.shareBirthday||d.shareBirthdayGroup):Boolean(d.shareBirthdayGroup);
   if(!visibleToViewer)continue;
   if(r.user_id===user.id)continue;
   const nm=[d.lastName,d.firstName].filter(Boolean).join(' ').trim()||String(r.child||'').trim();
   if(!nm)continue;
   const cPerms=normalizeChildPermissions(d.childPermissions);
   const childAcc=db.prepare('SELECT id FROM users WHERE email=?').get('child-'+(d.sameChildOf||canon)+'@invite.local');
   addBdayEntry({id:'child-'+canon,userId:childAcc?.id||'',personKind:'child',name:nm,birthDate:bd,includeYear:isStaffViewer&&Boolean(d.shareBirthday),photoUrl:cPerms.showPhoto?photoUrlFor('child-'+canon):'',groupId:g.id,groupName:g.name});
  }
  if(g.owner_id){
   const owPrefs=getOwnerPrefs(g.owner_id);
   const owP=owPrefs.coachProfile||{};
   const owBd=text(owP.birthDate,10);
   if(owP.shareBirthday===true&&/^\d{4}-\d{2}-\d{2}$/.test(owBd)){
    const owRow=getUserRow(g.owner_id);
    const owName=[owP.lastName,owP.firstName].filter(Boolean).join(' ').trim()||owRow?.name||'';
    if(owName)addBdayEntry({id:'coach-'+g.owner_id,userId:g.owner_id,personKind:'teacher',name:owName,birthDate:owBd,includeYear:false,photoUrl:photoUrlFor('coach-'+g.owner_id),groupId:g.id,groupName:g.name});
   }
  }
  const seenAsstInGroup=new Set();
  for(const am of db.prepare("SELECT u.id,u.name FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=? AND m.role='assistant'").all(g.id)){
   if(seenAsstInGroup.has(am.id))continue;seenAsstInGroup.add(am.id);
   const aPrefs=getOwnerPrefs(am.id);
   const ap=aPrefs.assistantProfile||{};
   const aBd=text(ap.birthDate,10);
   if(ap.shareBirthday===true&&/^\d{4}-\d{2}-\d{2}$/.test(aBd)){
    addBdayEntry({id:'assistant-'+am.id,userId:am.id,personKind:'assistant',name:am.name,birthDate:aBd,includeYear:false,photoUrl:photoUrlFor('assistant-'+am.id),groupId:g.id,groupName:g.name});
   }
  }
  const seenStuInGroup=new Set();
  for(const sm of db.prepare("SELECT u.id,u.name,u.email FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=? AND m.role='student'").all(g.id)){
   if(seenStuInGroup.has(sm.id))continue;seenStuInGroup.add(sm.id);
   if(/^child-([a-zA-Z0-9_-]+)@invite\.local$/.test(String(sm.email||'')))continue;
   const sPrefs=getOwnerPrefs(sm.id);
   const sp=sPrefs.studentProfile||{};
   const sBd=text(sp.birthDate,10);
   if(sp.shareBirthday===true&&/^\d{4}-\d{2}-\d{2}$/.test(sBd)){
    const sName=[sp.lastName,sp.firstName].filter(Boolean).join(' ').trim()||sm.name;
    addBdayEntry({id:'student-'+sm.id,userId:sm.id,personKind:'student',name:sName,birthDate:sBd,includeYear:false,photoUrl:photoUrlFor('student-'+sm.id),groupId:g.id,groupName:g.name});
   }
  }
 }
 const birthdayReminders=[...bdayMap.values()].sort((a,b)=>a.monthDay.localeCompare(b.monthDay)||a.name.localeCompare(b.name,'ru',{sensitivity:'base'}));
 const adminQuota=role==='teacher'?getAdminQuotaStatus(db,user.id):null;
 const parentPhotoKey=role==='parent'?('parent-'+user.id):'';
 const parentPhotoUrl=parentPhotoKey?photoUrlFor(parentPhotoKey):'';
 const parentProfileBase=prefs.parentProfile||{firstName:user.name,lastName:''};
 const parentProfileOut={...parentProfileBase,ageYears:computeAgeYears(parentProfileBase.birthDate||''),...(parentPhotoKey?{photoKey:parentPhotoKey,photoUrl:parentPhotoUrl}:{})};
 const groupPhotos=Object.fromEntries(groups.map(g=>[g.id,photoUrlFor('grpphoto-'+g.id)]));
 const ownedGroupIds=groups.filter(g=>g.owner_id===user.id).map(g=>g.id);
 const uiLayout=normalizeUiLayout(prefs.uiLayout);
 const rawOwnerPin=Number(db.prepare("SELECT value FROM platform_settings WHERE key='owner_pinned_release_code'").get()?.value||0);
 const ownerPinnedReleaseCode=PREVIOUS_RELEASES_ARCHIVE.some(r=>r.versionCode===rawOwnerPin)?rawOwnerPin:0;
 const data={events,notices:visibleNoticesList,messages:visibleMessageNotes,blockedUsers,groupChats,groupChatCandidates,groupChatAuthorPhotos,groupMedia,chatReadAt,chatPeerReceipts,groupChatCaps,groupChatPolicies,groupChatMembers,paymentReminders,groupPayPalUrls,defaultPayPalUrl,attendanceRecords,childAttendance,childAttendanceByDate,studentAttendance,studentAttendanceByDate,groupBirthdays,birthdayReminders,uiLayout,ownerPinnedReleaseCode,previousReleases:PREVIOUS_RELEASES_ARCHIVE,responses:{},invitations:[],groupInvites:[],coachId,coachGroups:groups.map(g=>({id:g.id,name:g.name})),groupPhotos,ownedGroupIds,adminQuota,groupStaff,groupArchives,keepArchiveOnRemove:Boolean(prefs.keepArchiveOnRemove),reminderSettings,seenEventAlerts,assistants,parentChildren:children,parentName:user.name,parentProfile:parentProfileOut,coachProfile,childDetails:Object.fromEntries(children.map(c=>[c.id,{firstName:c.firstName,lastName:c.lastName,birthDate:c.birthDate,ageYears:c.ageYears??computeAgeYears(c.birthDate||''),shareBirthday:c.shareBirthday,shareBirthdayGroup:Boolean(c.shareBirthdayGroup)}])),childColors:prefs.childColors||{},childPhoneLinks:{},assistantDemoSeeded:true,calendarShowcaseGroups:groups.map(g=>g.id),paymentDemoGroups:groups.map(g=>g.id)};
 if(role==='assistant'){
  const assistantPhotoKey='assistant-'+user.id;
  const ap=prefs.assistantProfile||{};
  data.assistantProfile={id:user.id,name:user.name,birthDate:text(ap.birthDate,10),shareBirthday:Boolean(ap.shareBirthday),photoKey:assistantPhotoKey,photoUrl:photoUrlFor(assistantPhotoKey)};
 }
 if(role==='student'){
  const linkedMatch=linkedChildRawMatch;
  const studentPhotoKey=linkedMatch?'child-'+linkedMatch[1]:'student-'+user.id;
  const rootDet=rootDetForStu;
  const cPerms=isLinkedChildAccount?normalizeChildPermissions(rootDet.childPermissions):normalizeChildPermissions({});
  const loginName=linkedMatch?([rootDet.firstName,rootDet.lastName].filter(Boolean).join(' ').trim()||user.name):'';
  const stuBirthDate=linkedMatch?(rootDet.birthDate||''):(prefs.studentProfile?.birthDate||'');
  const stuAgeYears=linkedMatch?linkedChildAgeYears:computeAgeYears(stuBirthDate);
  const stuShareBday=linkedMatch?Boolean(rootDet.shareBirthdayGroup):Boolean(prefs.studentProfile?.shareBirthday);
  data.studentProfile={id:user.id,name:user.name,loginName,hasPassword:Boolean(prefs.childPasswordSet),linkedChild:isLinkedChildAccount,graduatedAdult:isGraduatedAdultStudent,birthDate:stuBirthDate,ageYears:stuAgeYears,shareBirthday:stuShareBday,childPermissions:cPerms,group:groups[0]?.id||'',groupIds:groups.map(g=>g.id),groupList:groups.map(g=>({id:g.id,name:g.name})),groupName:groups.map(g=>g.name).join(' · '),photoKey:studentPhotoKey,photoUrl:(!isLinkedChildAccount||cPerms.showPhoto)?photoUrlFor(studentPhotoKey):''};
 }
 {
  const legalAds=getLegalAndAdsConfig(db);
  const stuAge=role==='student'?(data.studentProfile?.ageYears??null):null;
  const eligibleAdult=role==='parent'||(role==='student'&&!isLinkedChildAccount&&stuAge!==null&&stuAge>=18);
  const exemptByAdmin=groups.length>0&&groups.some(g=>isAdminAdsDisabled(db,g.owner_id));
  const adFreeRec=eligibleAdult?getUserAdFreeRecord(db,user.id):{active:false,untilMs:0};
  const activeAdFreeOrders=eligibleAdult?listAllAddonOrders(db).filter(o=>o.userId===user.id&&o.kind==='adfree'&&o.status!=='paid'&&o.status!=='cancelled').slice(0,3).map(o=>({code:o.code,mode:o.mode,status:o.status,amountCents:o.amountCents,amountFormatted:o.amountFormatted,claimedAt:o.claimedAt||0,createdAt:o.createdAt||0})):[];
  const hasCreative=legalAds.adsMode==='admob'?Boolean(legalAds.admobClient):Boolean(legalAds.bannerTitle||legalAds.bannerText||legalAds.bannerImageUrl);
  const showAds=Boolean(eligibleAdult&&!exemptByAdmin&&!adFreeRec.active&&legalAds.adsEnabled&&hasCreative);
  data.adsState={
   eligible:eligibleAdult,
   exemptByAdmin,
   adFreeActive:adFreeRec.active,
   adFreeUntilMs:adFreeRec.untilMs||0,
   showAds,
   mode:showAds?legalAds.adsMode:'none',
   maxPerDay:legalAds.maxPerDay,
   delaySeconds:legalAds.delaySeconds,
   skipSeconds:legalAds.skipSeconds,
   cooldownMinutes:legalAds.cooldownMinutes,
   banner:(showAds&&legalAds.adsMode==='custom')?{title:legalAds.bannerTitle,text:legalAds.bannerText,url:legalAds.bannerUrl,imageUrl:legalAds.bannerImageUrl}:null,
   admob:(showAds&&legalAds.adsMode==='admob')?{client:legalAds.admobClient,slot:legalAds.admobSlot}:null,
   yearPriceCents:legalAds.adFreeYearCents,
   yearPriceFormatted:legalAds.adFreeYearFormatted,
   ibanReady:legalAds.ibanReady,
   paymentContact:legalAds.paymentContact,
   activeOrders:activeAdFreeOrders
  };
 }
 data.storeBilling=getPublicStoreBillingCatalog(db,user);
 if(prefs.selectedChildId&&children.some(c=>c.id===prefs.selectedChildId))data.selectedChildId=prefs.selectedChildId;
 const state={role,data,user:{id:user.id,name:user.name,email:user.email},needsInvitation:user.base_role==='member'&&!groups.length};
 const version=createHash('sha256').update(JSON.stringify(state)).digest('hex');return{...state,version};
}
export function saveWorkspaceState(db,user,{version,ops,offlineReplay},groupAccess){
 if(!Array.isArray(ops)||ops.length>120)deny('invalid',400);
 db.exec('BEGIN IMMEDIATE');
 try{
  if(!offlineReplay&&getWorkspaceState(db,user).version!==version)deny('state_changed',409);
  const run=(sql,...args)=>db.prepare(sql).run(...args),get=(sql,...args)=>db.prepare(sql).get(...args);
  for(const op of ops){
   const v=op.value||{},entity=op.entity,id=text(v.id,150);if(!/^[a-zA-Z0-9_-]{1,150}$/.test(id)&&!['profile','colors','selection'].includes(entity))deny('invalid',400);
   if(entity==='group'){
    const old=get('SELECT * FROM groups WHERE id=?',id);if(user.base_role!=='coach'||old&&old.owner_id!==user.id)deny();if(!text(v.name,100))deny('invalid',400);
    if(old){run('UPDATE groups SET name=? WHERE id=?',text(v.name,100),id)}else{const q=getAdminQuotaStatus(db,user.id);if(q.groupsUsed>=q.maxGroups)deny('group_limit_reached',403);run('INSERT INTO groups(id,owner_id,name) VALUES(?,?,?)',id,user.id,text(v.name,100))}
   }else if(entity==='event'){
    const old=get('SELECT * FROM events WHERE id=?',id),a=groupAccess(user,v.group);
    if(old&&old.group_id!==v.group&&groupAccess(user,old.group_id).role!=='coach')deny();
    if(a.role!=='coach'&&!(a.role==='assistant'&&(old?(a.permissions.editAll||a.permissions.editOwn&&old.author_id===user.id):a.permissions.createEvents)))deny();
    const date=text(v.date,10),start=text(v.time,5),end=text(v.endTime,5),title=text(v.title),type=text(v.type,100);
    const isStdType=['lesson','performance','other'].includes(type);
    const isCustomType=v.customType===true&&!isStdType&&type.length>0;
    if(!title||(!isStdType&&!isCustomType)||!/^\d{4}-\d{2}-\d{2}$/.test(date)||!Number.isFinite(Date.parse(date))||new Date(date).toISOString().slice(0,10)!==date||!/^([01]\d|2[0-3]):[0-5]\d$/.test(start)||!/^([01]\d|2[0-3]):[0-5]\d$/.test(end)||end<=start)deny('invalid_event',400);
    const oldDet=old?json(old.details):{};
    const nowIso=new Date().toISOString();
    const extra=JSON.stringify({customType:isCustomType,place:text(v.place,500),outfit:text(v.outfit,500),bring:text(v.bring,500),gather:/^([01]\d|2[0-3]):[0-5]\d$/.test(v.gather)?v.gather:start,seriesId:text(v.seriesId,100)||oldDet.seriesId||'',cancelled:old?Boolean(oldDet.cancelled):false,cancelledAt:old?text(oldDet.cancelledAt,40):'',cancelledBy:old?text(oldDet.cancelledBy,120):'',cancelReason:old?text(oldDet.cancelReason,200):'',absences:(old&&oldDet.absences&&typeof oldDet.absences==='object'&&!Array.isArray(oldDet.absences))?oldDet.absences:{},createdAt:oldDet.createdAt||nowIso,updatedAt:nowIso,isUpdated:Boolean(old),updatedByName:user.name,updatedById:user.id});
    if(old)run('UPDATE events SET group_id=?,title=?,type=?,date=?,start=?,end=?,details=? WHERE id=?',v.group,title,type,date,start,end,extra,id);else run('INSERT INTO events(id,group_id,author_id,title,type,date,start,end,details) VALUES(?,?,?,?,?,?,?,?,?)',id,v.group,user.id,title,type,date,start,end,extra);
   }else if(['notice','message','payment'].includes(entity)){
    const a=groupAccess(user,v.group),old=get('SELECT * FROM annotations WHERE id=?',id);if(old&&(old.group_id!==v.group||old.kind!==entity))deny();
    if(entity==='notice'&&a.role!=='coach'&&a.role!=='assistant'||entity==='payment'&&a.role!=='coach'&&!(a.role==='assistant'&&a.permissions.managePayments))deny();
    if(entity==='message'){
     if(old&&old.author_id!==user.id)deny();
     const gPolRow=get('SELECT chat_policy FROM groups WHERE id=?',v.group);
     const caps=effectiveChatCaps(normalizeChatPolicy(json(gPolRow?.chat_policy)),a.role,user.id);
     if(!caps.chat)deny('forbidden',403);
     const lcPerms=getLinkedChildPermissions(db,user);
     if(lcPerms&&!lcPerms.allowChat)deny('forbidden',403);
    }
    let value;if(entity==='payment'){
     if(old&&old.author_id&&old.author_id!==user.id)deny('forbidden',403);
     if(!text(v.title)||!/^\d{4}-\d{2}-\d{2}$/.test(v.dueDate)||!Number.isFinite(Date.parse(v.dueDate))||new Date(v.dueDate).toISOString().slice(0,10)!==v.dueDate)deny('invalid',400);
     const oldVal=old?json(old.value):{};
     const paidEntries=oldVal.paidEntries&&typeof oldVal.paidEntries==='object'&&!Array.isArray(oldVal.paidEntries)?oldVal.paidEntries:{};
     const claimedEntries=oldVal.claimedEntries&&typeof oldVal.claimedEntries==='object'&&!Array.isArray(oldVal.claimedEntries)?oldVal.claimedEntries:{};
     const paypalUrl=Object.hasOwn(v,'paypalUrl')?sanitizePayPalUrl(v.paypalUrl):sanitizePayPalUrl(oldVal.paypalUrl||'');
     value={title:text(v.title),description:text(v.description,2000),amount:text(v.amount,30),currency:text(v.currency,8),dueDate:v.dueDate,paypalUrl,authorName:oldVal.authorName||user.name,paidEntries,claimedEntries};
     if(Object.hasOwn(v,'paypalUrl')&&v.savePayPal!==false){
      const rawMy=get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value;
      const myPrefs=rawMy?json(rawMy):{};
      const urlMap=myPrefs.groupPayPalUrls&&typeof myPrefs.groupPayPalUrls==='object'&&!Array.isArray(myPrefs.groupPayPalUrls)?myPrefs.groupPayPalUrls:{};
      if(paypalUrl){urlMap[v.group]=paypalUrl;myPrefs.defaultPayPalUrl=paypalUrl;}
      else delete urlMap[v.group];
      myPrefs.groupPayPalUrls=urlMap;
      run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(myPrefs));
     }
    }else{const cleanTitle=text(v.title),cleanBody=text(v.text,4000);if(!cleanTitle&&!cleanBody)deny('invalid',400);assertCleanChatText(db,cleanTitle,cleanBody);value={title:cleanTitle?encryptStoredText(db,cleanTitle):'',text:cleanBody?encryptStoredText(db,cleanBody):'',author:user.name,from:user.name,createdAt:old?json(old.value).createdAt:new Date().toISOString(),date:new Date().toISOString()};if(entity==='notice')value.audiences=normalizeNoticeAudiences(v.audiences);const mid=text(v.mediaId,150);if(mid)value.mediaId=mid;}
    if(entity==='payment'&&!value.title&&!value.text)deny('invalid',400);
    if(old)run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(value),id);else run('INSERT INTO annotations VALUES(?,?,?,?,?)',entity,id,v.group,user.id,JSON.stringify(value));
   }else if(entity==='attendance'){
    const a=groupAccess(user,v.group),old=get('SELECT * FROM annotations WHERE id=?',id);
    if(old&&(old.group_id!==v.group||old.kind!=='attendance'))deny();
    if(a.role!=='coach'&&!(a.role==='assistant'&&a.permissions.manageAttendance))deny();
    const date=text(v.date,10);
    if(!/^\d{4}-\d{2}-\d{2}$/.test(date)||!Number.isFinite(Date.parse(date))||new Date(date).toISOString().slice(0,10)!==date)deny('invalid',400);
    const rawEntries=v.entries&&typeof v.entries==='object'&&!Array.isArray(v.entries)?v.entries:{};
    const entries={};
    for(const [k,val]of Object.entries(rawEntries).slice(0,300)){const ck=text(k,150);if(ck&&(val===true||val==='present'))entries[ck]=true}
    const value={date,entries,updatedBy:user.name,updatedAt:new Date().toISOString()};
    if(old)run('UPDATE annotations SET author_id=?,value=? WHERE id=?',user.id,JSON.stringify(value),id);else run('INSERT INTO annotations VALUES(?,?,?,?,?)','attendance',id,v.group,user.id,JSON.stringify(value));
   }else if(entity==='assistant'){
    const m=get('SELECT * FROM memberships WHERE id=? AND role=?',id,'assistant');if(!m)deny();
    if(m.user_id===user.id&&v.name){run('UPDATE users SET name=? WHERE id=?',text(v.name,100),user.id);continue}
    if(groupAccess(user,m.group_id).role!=='coach'||groupAccess(user,v.groupId).role!=='coach')deny();
    const p=Object.fromEntries(['createEvents','editOwn','editAll','inviteParents','inviteStudents','managePayments','manageAttendance','viewParentPhones','deleteGroups'].map(k=>[k,v.permissions?.[k]===true]));run('UPDATE memberships SET group_id=?,permissions=? WHERE id=?',v.groupId,JSON.stringify(p),id);
   }else if(entity==='child'){
    const m=get('SELECT * FROM memberships WHERE id=? AND user_id=? AND role=?',id.replace(/^child-/,''),user.id,'parent');if(!m)deny();
    if(!text(v.firstName,100))deny('invalid',400);const birth=text(v.birthDate,10);if(birth&&(!/^\d{4}-\d{2}-\d{2}$/.test(birth)||!Number.isFinite(Date.parse(birth))||birth>new Date().toISOString().slice(0,10)))deny('invalid',400);
    const oldDetails=json(m.details),canonicalId=oldDetails.linkedFrom||m.id,rootSameKey=oldDetails.sameChildOf||canonicalId;
    const baseDetails={firstName:text(v.firstName,100),lastName:text(v.lastName,100),birthDate:birth,shareBirthday:v.shareBirthday===true,shareBirthdayGroup:v.shareBirthdayGroup===true};
    const childName=[baseDetails.lastName,baseDetails.firstName].filter(Boolean).join(' ');
    const nextPerms=v.childPermissions?normalizeChildPermissions(v.childPermissions):undefined;
    const preserveMeta=(src,base)=>{const out={...base};if(nextPerms)out.childPermissions=nextPerms;else if(src.childPermissions)out.childPermissions=normalizeChildPermissions(src.childPermissions);if(src.linkedFrom)out.linkedFrom=src.linkedFrom;if(src.sameChildOf)out.sameChildOf=src.sameChildOf;return out};
    run('UPDATE memberships SET child=?,details=? WHERE id=?',childName,JSON.stringify(preserveMeta(oldDetails,baseDetails)),m.id);
    for(const peer of db.prepare("SELECT id,details FROM memberships WHERE role='parent' AND id<>?").all(m.id)){
     const pd=json(peer.details);
     const peerCanon=pd.linkedFrom||peer.id;
     const peerSame=pd.sameChildOf||peerCanon;
     if(peerCanon===canonicalId||peerSame===rootSameKey){
      run('UPDATE memberships SET child=?,details=? WHERE id=?',childName,JSON.stringify(preserveMeta(pd,baseDetails)),peer.id);
     }
    }
    run('UPDATE users SET name=? WHERE email IN (?,?)',childName,'child-'+rootSameKey+'@invite.local','child-'+canonicalId+'@invite.local');
   }else if(['profile','colors','selection'].includes(entity)){
    const prefs=json(get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value);
    if(entity==='profile'){const phone2=text(v.phone2,40);const profile={firstName:text(v.firstName,100),lastName:text(v.lastName,100),phone:text(v.phone,40),phone2,phone2Label:phone2?text(v.phone2Label,60):'',birthDate:text(v.birthDate,10),shareBirthday:v.shareBirthday===true};if(!profile.firstName)deny('invalid',400);if(user.base_role!=='coach'&&!validPhone(profile.phone))deny('phone_required',400);if(profile.phone2&&!validPhone(profile.phone2))deny('phone_required',400);const pkey=user.base_role==='coach'?'coachProfile':'parentProfile';prefs[pkey]=profile;run('UPDATE users SET name=? WHERE id=?',[profile.firstName,profile.lastName].filter(Boolean).join(' '),user.id)}
    if(entity==='colors'){const allowed=new Set(db.prepare('SELECT id FROM memberships WHERE user_id=? AND role=?').all(user.id,'parent').map(m=>'child-'+m.id));prefs.childColors=Object.fromEntries(Object.entries(v).filter(([k,c])=>allowed.has(k)&&/^#[a-f0-9]{6}$/i.test(c)))}
    if(entity==='selection')prefs.selectedChildId=text(v.child,150);
    run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
   }else deny('invalid',400);
  }
  db.exec('COMMIT');return getWorkspaceState(db,user);
 }catch(error){db.exec('ROLLBACK');throw error}
}
