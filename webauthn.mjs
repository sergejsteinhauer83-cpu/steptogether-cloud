import {createHash,createPublicKey,randomBytes,timingSafeEqual,verify} from 'node:crypto';

const TTL_MS=5*60*1000;
const b64u=buf=>Buffer.from(buf).toString('base64url');
const fromB64u=str=>Buffer.from(String(str||''),'base64url');
const sha256=buf=>createHash('sha256').update(buf).digest();
const isIpHost=host=>/^\d{1,3}(\.\d{1,3}){3}$/.test(host)||host.startsWith('[');

export function initWebAuthn(db){
 db.exec(`CREATE TABLE IF NOT EXISTS passkeys(
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  rp_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  alg INTEGER NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  label TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
 );`);
}

export function createWebAuthnService(db,fail){
 initWebAuthn(db);
 const challenges=new Map();
 const get=(sql,...p)=>db.prepare(sql).get(...p);
 const all=(sql,...p)=>db.prepare(sql).all(...p);
 const run=(sql,...p)=>db.prepare(sql).run(...p);

 function prune(){
  const now=Date.now();
  for(const [k,v] of challenges)if(v.expires<now)challenges.delete(k);
 }

 function resolveOrigin(req,publicOrigin){
  const localOrigin='http://'+(req.headers.host||'localhost');
  const reqOrigin=typeof req.headers.origin==='string'?req.headers.origin:'';
  const activeOrigin=(reqOrigin&&(reqOrigin===publicOrigin||reqOrigin===localOrigin))?reqOrigin:(publicOrigin||localOrigin);
  let u;
  try{u=new URL(activeOrigin)}catch{fail(400,'invalid_origin')}
  const rpId=u.hostname;
  const supported=!isIpHost(rpId)&&(u.protocol==='https:'||rpId==='localhost');
  return{origin:u.origin,rpId,supported};
 }

 function parseAuthData(buf){
  if(buf.length<37)fail(400,'biometrics_failed');
  const rpIdHash=buf.subarray(0,32);
  const flags=buf[32];
  const counter=buf.readUInt32BE(33);
  return{rpIdHash,userPresent:Boolean(flags&0x01),userVerified:Boolean(flags&0x04),counter};
 }

 function status(req,publicOrigin,user){
  const ctx=resolveOrigin(req,publicOrigin);
  const rows=all('SELECT id,label,created_at as createdAt FROM passkeys WHERE user_id=? AND rp_id=? ORDER BY created_at DESC',user.id,ctx.rpId);
  const total=get('SELECT COUNT(*) as c FROM passkeys WHERE user_id=?',user.id)?.c||0;
  return{supported:ctx.supported,rpId:ctx.rpId,count:rows.length,totalCount:total,credentials:rows};
 }

 function registerOptions(req,publicOrigin,user){
  prune();
  const ctx=resolveOrigin(req,publicOrigin);
  if(!ctx.supported)fail(400,'biometrics_domain_required');
  const challenge=b64u(randomBytes(32));
  const challengeId=b64u(randomBytes(18));
  challenges.set(challengeId,{challenge,userId:user.id,rpId:ctx.rpId,origin:ctx.origin,type:'register',expires:Date.now()+TTL_MS});
  const excludeCredentials=all('SELECT id FROM passkeys WHERE user_id=? AND rp_id=?',user.id,ctx.rpId).map(r=>({type:'public-key',id:r.id}));
  return{
   challengeId,
   publicKey:{
    challenge,
    rp:{name:'StepTogether',id:ctx.rpId},
    user:{id:b64u(Buffer.from(user.id,'utf8')),name:user.email,displayName:user.name},
    pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
    timeout:60000,
    attestation:'none',
    authenticatorSelection:{authenticatorAttachment:'platform',userVerification:'required',residentKey:'preferred'},
    excludeCredentials
   }
  };
 }

 function registerVerify(req,publicOrigin,user,body){
  prune();
  const entry=challenges.get(String(body?.challengeId||''));
  if(!entry||entry.type!=='register'||entry.userId!==user.id||entry.expires<Date.now())fail(400,'biometrics_expired');
  challenges.delete(String(body.challengeId));

  const credId=typeof body?.id==='string'?body.id.trim():'';
  const alg=Number(body?.alg);
  if(!credId||credId.length>512||![-7,-257].includes(alg))fail(400,'biometrics_failed');

  let clientData;
  try{clientData=JSON.parse(fromB64u(body.clientDataJSON).toString('utf8'))}catch{fail(400,'biometrics_failed')}
  if(clientData.type!=='webauthn.create'||clientData.challenge!==entry.challenge||clientData.origin!==entry.origin)fail(400,'biometrics_failed');

  const authBuf=fromB64u(body.authenticatorData);
  const authData=parseAuthData(authBuf);
  if(!timingSafeEqual(authData.rpIdHash,sha256(Buffer.from(entry.rpId,'utf8')))||!authData.userPresent)fail(400,'biometrics_failed');

  const spkiBuf=fromB64u(body.publicKey);
  if(spkiBuf.length<32||spkiBuf.length>2048)fail(400,'biometrics_failed');
  try{createPublicKey({key:spkiBuf,format:'der',type:'spki'})}catch{fail(400,'biometrics_failed')}

  const label=typeof body?.label==='string'?body.label.trim().slice(0,80):'';
  run('INSERT OR REPLACE INTO passkeys(id,user_id,rp_id,public_key,alg,counter,label,created_at) VALUES(?,?,?,?,?,?,?,?)',
   credId,user.id,entry.rpId,b64u(spkiBuf),alg,authData.counter,label,new Date().toISOString());
  const count=get('SELECT COUNT(*) as c FROM passkeys WHERE user_id=? AND rp_id=?',user.id,entry.rpId)?.c||0;
  return{ok:true,id:credId,count};
 }

 function removeCredentials(req,publicOrigin,user,credId=''){
  const ctx=resolveOrigin(req,publicOrigin);
  if(credId)run('DELETE FROM passkeys WHERE id=? AND user_id=?',String(credId),user.id);
  else run('DELETE FROM passkeys WHERE user_id=? AND rp_id=?',user.id,ctx.rpId);
  const count=get('SELECT COUNT(*) as c FROM passkeys WHERE user_id=? AND rp_id=?',user.id,ctx.rpId)?.c||0;
  return{ok:true,count};
 }

 function loginOptions(req,publicOrigin,body){
  prune();
  const ctx=resolveOrigin(req,publicOrigin);
  if(!ctx.supported)fail(400,'biometrics_domain_required');
  const email=typeof body?.email==='string'?body.email.trim().toLowerCase():'';
  const hintIds=Array.isArray(body?.credentialIds)?body.credentialIds.filter(x=>typeof x==='string'&&x.length>0&&x.length<=512).slice(0,20):[];
  let allowCredentials=[];
  if(email){
   const u=get('SELECT id FROM users WHERE email=?',email);
   if(u)allowCredentials=all('SELECT id FROM passkeys WHERE user_id=? AND rp_id=?',u.id,ctx.rpId).map(r=>({type:'public-key',id:r.id}));
   if(!allowCredentials.length)fail(404,'biometrics_not_enrolled');
  }else if(hintIds.length){
   const placeholders=hintIds.map(()=>'?').join(',');
   allowCredentials=all(`SELECT id FROM passkeys WHERE rp_id=? AND id IN (${placeholders})`,ctx.rpId,...hintIds).map(r=>({type:'public-key',id:r.id}));
  }
  const challenge=b64u(randomBytes(32));
  const challengeId=b64u(randomBytes(18));
  challenges.set(challengeId,{challenge,rpId:ctx.rpId,origin:ctx.origin,type:'login',expires:Date.now()+TTL_MS});
  return{
   challengeId,
   publicKey:{
    challenge,
    rpId:ctx.rpId,
    timeout:60000,
    userVerification:'required',
    ...(allowCredentials.length?{allowCredentials}:{})
   }
  };
 }

 function loginVerify(req,publicOrigin,body){
  prune();
  const entry=challenges.get(String(body?.challengeId||''));
  if(!entry||entry.type!=='login'||entry.expires<Date.now())fail(400,'biometrics_expired');
  challenges.delete(String(body.challengeId));

  const credId=typeof body?.id==='string'?body.id.trim():'';
  const row=credId?get('SELECT p.*,u.email,u.name,u.base_role FROM passkeys p JOIN users u ON u.id=p.user_id WHERE p.id=? AND p.rp_id=?',credId,entry.rpId):null;
  if(!row)fail(401,'biometrics_not_enrolled');

  const clientDataRaw=fromB64u(body.clientDataJSON);
  let clientData;
  try{clientData=JSON.parse(clientDataRaw.toString('utf8'))}catch{fail(400,'biometrics_failed')}
  if(clientData.type!=='webauthn.get'||clientData.challenge!==entry.challenge||clientData.origin!==entry.origin)fail(401,'biometrics_failed');

  const authRaw=fromB64u(body.authenticatorData);
  const authData=parseAuthData(authRaw);
  if(!timingSafeEqual(authData.rpIdHash,sha256(Buffer.from(entry.rpId,'utf8')))||!authData.userPresent)fail(401,'biometrics_failed');
  if(row.counter>0&&authData.counter>0&&authData.counter<=row.counter)fail(401,'biometrics_failed');

  const sigRaw=fromB64u(body.signature);
  const signedData=Buffer.concat([authRaw,sha256(clientDataRaw)]);
  let pubKey;
  try{pubKey=createPublicKey({key:fromB64u(row.public_key),format:'der',type:'spki'})}catch{fail(401,'biometrics_failed')}
  if(!verify('sha256',signedData,pubKey,sigRaw))fail(401,'biometrics_failed');

  if(authData.counter>row.counter)run('UPDATE passkeys SET counter=? WHERE id=?',authData.counter,row.id);
  return{id:row.user_id,email:row.email,name:row.name,base_role:row.base_role};
 }

 function readOwnerPasskeys(){
  try{
   const raw=get("SELECT value FROM platform_settings WHERE key='owner_passkeys_json'")?.value||'[]';
   const arr=JSON.parse(raw);
   return Array.isArray(arr)?arr.filter(x=>x&&typeof x.id==='string'&&typeof x.rpId==='string'&&typeof x.publicKey==='string'):[];
  }catch{return[]}
 }

 function writeOwnerPasskeys(list){
  run("INSERT OR REPLACE INTO platform_settings(key,value) VALUES('owner_passkeys_json',?)",JSON.stringify(list));
 }

 function ownerStatus(req,publicOrigin){
  const ctx=resolveOrigin(req,publicOrigin);
  const allList=readOwnerPasskeys();
  const rows=allList.filter(p=>p.rpId===ctx.rpId).map(p=>({id:p.id,label:p.label||'Touch ID / Passkey',createdAt:p.createdAt||''}));
  return{supported:ctx.supported,rpId:ctx.rpId,count:rows.length,totalCount:allList.length,credentials:rows};
 }

 function ownerRegisterOptions(req,publicOrigin,ownerEmail='sergejsteinhauer83@gmail.com'){
  prune();
  const ctx=resolveOrigin(req,publicOrigin);
  if(!ctx.supported)fail(400,'biometrics_domain_required');
  const challenge=b64u(randomBytes(32));
  const challengeId=b64u(randomBytes(18));
  challenges.set(challengeId,{challenge,userId:'__owner__',rpId:ctx.rpId,origin:ctx.origin,type:'owner_register',expires:Date.now()+TTL_MS});
  const excludeCredentials=readOwnerPasskeys().filter(p=>p.rpId===ctx.rpId).map(p=>({type:'public-key',id:p.id}));
  return{
   challengeId,
   publicKey:{
    challenge,
    rp:{name:'Пульт Владельца · StepTogether',id:ctx.rpId},
    user:{id:b64u(Buffer.from('steptogether-owner-v1','utf8')),name:ownerEmail||'owner@steptogether',displayName:'Владелец StepTogether'},
    pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
    timeout:60000,
    attestation:'none',
    authenticatorSelection:{authenticatorAttachment:'platform',userVerification:'required',residentKey:'preferred'},
    excludeCredentials
   }
  };
 }

 function ownerRegisterVerify(req,publicOrigin,body){
  prune();
  const entry=challenges.get(String(body?.challengeId||''));
  if(!entry||entry.type!=='owner_register'||entry.userId!=='__owner__'||entry.expires<Date.now())fail(400,'biometrics_expired');
  challenges.delete(String(body.challengeId));

  const credId=typeof body?.id==='string'?body.id.trim():'';
  const alg=Number(body?.alg);
  if(!credId||credId.length>512||![-7,-257].includes(alg))fail(400,'biometrics_failed');

  let clientData;
  try{clientData=JSON.parse(fromB64u(body.clientDataJSON).toString('utf8'))}catch{fail(400,'biometrics_failed')}
  if(clientData.type!=='webauthn.create'||clientData.challenge!==entry.challenge||clientData.origin!==entry.origin)fail(400,'biometrics_failed');

  const authBuf=fromB64u(body.authenticatorData);
  const authData=parseAuthData(authBuf);
  if(!timingSafeEqual(authData.rpIdHash,sha256(Buffer.from(entry.rpId,'utf8')))||!authData.userPresent)fail(400,'biometrics_failed');

  const spkiBuf=fromB64u(body.publicKey);
  if(spkiBuf.length<32||spkiBuf.length>2048)fail(400,'biometrics_failed');
  try{createPublicKey({key:spkiBuf,format:'der',type:'spki'})}catch{fail(400,'biometrics_failed')}

  const label=typeof body?.label==='string'&&body.label.trim()?body.label.trim().slice(0,80):'Mac Touch ID / Passkey';
  const next=readOwnerPasskeys().filter(p=>p.id!==credId);
  next.unshift({id:credId,rpId:entry.rpId,publicKey:b64u(spkiBuf),alg,counter:authData.counter,label,createdAt:new Date().toISOString()});
  writeOwnerPasskeys(next.slice(0,10));
  const count=next.slice(0,10).filter(p=>p.rpId===entry.rpId).length;
  return{ok:true,id:credId,count};
 }

 function ownerRemoveCredentials(req,publicOrigin,credId=''){
  const ctx=resolveOrigin(req,publicOrigin);
  const cur=readOwnerPasskeys();
  const next=credId?cur.filter(p=>p.id!==String(credId)):cur.filter(p=>p.rpId!==ctx.rpId);
  writeOwnerPasskeys(next);
  const count=next.filter(p=>p.rpId===ctx.rpId).length;
  return{ok:true,count};
 }

 function ownerLoginOptions(req,publicOrigin){
  prune();
  const ctx=resolveOrigin(req,publicOrigin);
  if(!ctx.supported)fail(400,'biometrics_domain_required');
  const forRp=readOwnerPasskeys().filter(p=>p.rpId===ctx.rpId);
  if(!forRp.length)fail(404,'biometrics_not_enrolled');
  const challenge=b64u(randomBytes(32));
  const challengeId=b64u(randomBytes(18));
  challenges.set(challengeId,{challenge,rpId:ctx.rpId,origin:ctx.origin,type:'owner_login',expires:Date.now()+TTL_MS});
  return{
   challengeId,
   publicKey:{
    challenge,
    rpId:ctx.rpId,
    timeout:60000,
    userVerification:'required',
    allowCredentials:forRp.map(p=>({type:'public-key',id:p.id}))
   }
  };
 }

 function ownerLoginVerify(req,publicOrigin,body){
  prune();
  const entry=challenges.get(String(body?.challengeId||''));
  if(!entry||entry.type!=='owner_login'||entry.expires<Date.now())fail(400,'biometrics_expired');
  challenges.delete(String(body.challengeId));

  const credId=typeof body?.id==='string'?body.id.trim():'';
  const allList=readOwnerPasskeys();
  const idx=allList.findIndex(p=>p.id===credId&&p.rpId===entry.rpId);
  if(idx<0)fail(401,'biometrics_not_enrolled');
  const row=allList[idx];

  const clientDataRaw=fromB64u(body.clientDataJSON);
  let clientData;
  try{clientData=JSON.parse(clientDataRaw.toString('utf8'))}catch{fail(400,'biometrics_failed')}
  if(clientData.type!=='webauthn.get'||clientData.challenge!==entry.challenge||clientData.origin!==entry.origin)fail(401,'biometrics_failed');

  const authRaw=fromB64u(body.authenticatorData);
  const authData=parseAuthData(authRaw);
  if(!timingSafeEqual(authData.rpIdHash,sha256(Buffer.from(entry.rpId,'utf8')))||!authData.userPresent)fail(401,'biometrics_failed');
  if(row.counter>0&&authData.counter>0&&authData.counter<=row.counter)fail(401,'biometrics_failed');

  const sigRaw=fromB64u(body.signature);
  const signedData=Buffer.concat([authRaw,sha256(clientDataRaw)]);
  let pubKey;
  try{pubKey=createPublicKey({key:fromB64u(row.publicKey),format:'der',type:'spki'})}catch{fail(401,'biometrics_failed')}
  if(!verify('sha256',signedData,pubKey,sigRaw))fail(401,'biometrics_failed');

  if(authData.counter>row.counter){
   allList[idx]={...row,counter:authData.counter};
   writeOwnerPasskeys(allList);
  }
  return{ok:true,id:row.id};
 }

 return{status,registerOptions,registerVerify,removeCredentials,loginOptions,loginVerify,ownerStatus,ownerRegisterOptions,ownerRegisterVerify,ownerRemoveCredentials,ownerLoginOptions,ownerLoginVerify};
}
