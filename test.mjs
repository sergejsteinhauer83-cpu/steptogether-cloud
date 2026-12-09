import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHomeServer} from './server.mjs';
const directory=mkdtempSync(path.join(path.dirname(fileURLToPath(import.meta.url)),'test-data-'));
const fakeApk=path.join(directory,'dummy.apk');writeFileSync(fakeApk,'APKDATA');
const ownerSecret='Test-Owner-Secret-2026!';
let app=createHomeServer({directory,port:0,downloadAPK:fakeApk,ownerSecret}),base;
async function request(route,{body,cookie,method,origin}={}){const r=await fetch(base+'/api/'+route,{method:method||(body?'POST':'GET'),headers:{...(cookie?{cookie}:{}),...(body?{'Content-Type':'application/json','X-Our-Stage':'1'}:{}),...(origin?{origin}:{})},body:body?JSON.stringify(body):undefined});return{status:r.status,json:await r.json(),cookie:r.headers.get('set-cookie')?.split(';')[0]}}
const password='Local-test-password-735!';
async function signup(email,invite){const r=await request('register',{body:{name:email,email,password,invite}});assert.equal(r.status,200);assert.match(r.cookie,/^ourstage=/);return r.cookie}
try{
 let address=await app.start();base='http://127.0.0.1:'+address.port;
 assert.equal((await request('workspace')).status,401);
 assert.equal((await request('register',{body:{name:'Short',email:'s@example.test',password:'123'}})).status,400);
 const owner=await signup('coach1@example.test'),second=await signup('coach2@example.test');
 for(const cookie of [owner,second]){const empty=(await request('workspace',{cookie})).json;assert.equal(empty.groups.length,0);assert.equal(empty.events.length,0);assert.equal(empty.members.length,0);assert.equal(empty.children.length,0)}
 const group=(await request('groups',{cookie:owner,body:{name:'Малыши'}})).json.id;
 const otherGroup=(await request('groups',{cookie:second,body:{name:'Малыши'}})).json.id;
 const fields={title:'Новогоднее выступление',type:'performance',date:'2026-12-19',start:'18:00',end:'19:00'};
 const eid=(await request('events',{cookie:owner,body:{group,...fields}})).json.id;
 const invitation=async role=>(await request('invites',{cookie:owner,body:{group,role}})).json.url;
 const parentURL=await invitation('parent');assert.equal(await invitation('parent'),parentURL,'one stable parent URL');
 const studentURL=await invitation('student');assert.notEqual(studentURL,parentURL);
 const assistantURL=await invitation('assistant'),tok=url=>new URL(url).searchParams.get('invite');
 const assistant=await signup('helper@example.test',tok(assistantURL));
 assert.equal((await request('join',{cookie:assistant,body:{token:tok(assistantURL)}})).status,200);
 const parent=await signup('parent@example.test',tok(parentURL));
 assert.equal((await request('join',{cookie:parent,body:{token:tok(parentURL),child:'Маша'}})).status,200);
 assert.equal((await request('join',{cookie:parent,body:{token:tok(parentURL),child:'Артём'}})).status,200);
 const pupil=await signup('pupil@example.test',tok(studentURL));await request('join',{cookie:pupil,body:{token:tok(studentURL)}});
 let ws=(await request('workspace',{cookie:parent})).json;assert.equal(ws.children.length,2);assert.equal(ws.events.length,1);assert.equal(ws.groups[0].name,'Малыши');
 assert.equal((await request('workspace',{cookie:second})).json.events.length,0,'other coach does not see first coach events');
 for(const cookie of [assistant,parent,pupil]){
  assert.equal((await request('events',{cookie,body:{group,...fields}})).status,403);
  assert.equal((await request('groups',{cookie,body:{name:'Forbidden'}})).status,403);
 }
 const membership=(await request('workspace',{cookie:owner})).json.members.find(m=>m.role==='assistant');
 await request('members/'+membership.id,{cookie:owner,method:'PUT',body:{createEvents:true,editOwn:true}});
 const helperEvent=(await request('events',{cookie:assistant,body:{group,...fields,title:'Тренировка',type:'lesson'}})).json.id;assert.ok(helperEvent);
 assert.equal((await request('events/'+helperEvent,{cookie:assistant,method:'PUT',body:{...fields,title:'Помощник меняет свою запись'}})).status,200);
 assert.equal((await request('events/'+eid,{cookie:assistant,method:'PUT',body:fields})).status,403,'cannot edit coach event with own-only permission');
 assert.equal((await request('events',{cookie:assistant,body:{group:otherGroup,...fields}})).status,403);
 assert.equal((await request('members/'+membership.id,{cookie:assistant,method:'PUT',body:{editAll:true}})).status,403,'cannot grant own rights');
 await request('members/'+membership.id,{cookie:owner,method:'PUT',body:{}});
 assert.equal((await request('events/'+helperEvent,{cookie:assistant,method:'PUT',body:fields})).status,403,'live revoke enforced on save');
 assert.equal((await request('events',{cookie:owner,body:{group,...fields,end:'17:00'}})).status,400);
 assert.equal((await request('groups',{cookie:owner,origin:'https://evil.example',body:{name:'Bad'}})).status,403);
 const ownerState=(await request('state',{cookie:owner})).json;
 assert.equal((await request('state',{cookie:parent,method:'PUT',body:{version:(await request('state',{cookie:parent})).json.version,ops:[{entity:'event',value:{id:eid,group,...fields,time:'18:00',endTime:'19:00'}}]}})).status,403);
 const payment={id:'payment-real-test',group,title:'Костюмы',description:'К выступлению',amount:'25',dueDate:'2026-12-19'};
 assert.equal((await request('state',{cookie:owner,method:'PUT',body:{version:ownerState.version,ops:[{entity:'payment',value:payment}]}})).status,200);
 assert.equal((await request('state',{cookie:owner,method:'PUT',body:{version:ownerState.version,ops:[{entity:'group',value:{id:group,name:'Stale update'}}]}})).status,409,'stale state must not overwrite another change');
 let parentState=(await request('state',{cookie:parent})).json;const childId=parentState.data.parentChildren[0].id;
 assert.equal((await request('state',{cookie:parent,method:'PUT',body:{version:parentState.version,ops:[{entity:'child',value:{id:childId,firstName:'Маша',lastName:'Тест',birthDate:'2018-01-02',shareBirthday:false}},{entity:'colors',value:{[childId]:'#FF6600'}}]}})).status,200);
 parentState=(await request('state',{cookie:parent})).json;assert.equal(parentState.data.childColors[childId],'#FF6600');assert.equal(parentState.data.childDetails[childId].birthDate,'2018-01-02');assert.equal((await request('state',{cookie:owner})).json.data.childDetails[childId].birthDate,'','birthday is private unless parent shares it');
 const childInvite=(await request('child-invite',{cookie:parent,body:{childId}})).json;assert.ok(childInvite.url);assert.equal((await request('join-link',{body:{token:tok(childInvite.url),role:'assistant',name:'Fake'}})).status,400,'child link cannot grant assistant role');
 const joinedChild=await request('join-link',{body:{token:tok(childInvite.url),role:'student',name:'Ignored'}});assert.equal(joinedChild.status,200);const childState=(await request('state',{cookie:joinedChild.cookie})).json;assert.equal(childState.role,'student');assert.equal(childState.data.studentProfile.name,'Тест Маша');
 assert.equal((await request('login',{body:{email:'coach1@example.test',password:'wrong-password'}})).status,401);
 const hashes=app.db.prepare('SELECT password_hash,salt FROM users').all();assert.equal(new Set(hashes.map(h=>h.password_hash)).size,hashes.length);assert.ok(hashes.every(h=>h.password_hash!==password));
 await app.close();app=createHomeServer({directory,port:0,downloadAPK:fakeApk,ownerSecret});address=await app.start();base='http://127.0.0.1:'+address.port;
 const login=await request('login',{body:{email:'coach1@example.test',password}});assert.equal(login.status,200);
 assert.equal((await request('workspace',{cookie:login.cookie})).json.events.length,2,'data persisted after server restart');

 assert.equal((await request('owner/dashboard')).status,401);
 const ownerLogin=await request('owner/login',{body:{secret:ownerSecret}});
 assert.equal(ownerLogin.status,200);
 await fetch(base+'/download/StepTogether.apk');
 await request('install-event',{body:{}});
 const dash=(await request('owner/dashboard',{cookie:ownerLogin.cookie})).json;
 assert.equal(dash.stats.totalCoaches,2);
 assert.equal(dash.stats.apkDownloads,1);
 assert.equal(dash.stats.pwaInstalls,1);
 const coach1Id=dash.coaches.find(c=>c.email==='coach1@example.test').id;
 await request('owner/subscription',{cookie:ownerLogin.cookie,body:{userId:coach1Id,action:'block'}});
 assert.equal((await request('state',{cookie:login.cookie})).status,402);
 assert.equal((await request('state',{cookie:parent})).status,200);
 await request('owner/subscription',{cookie:ownerLogin.cookie,body:{userId:coach1Id,action:'month'}});
 assert.equal((await request('state',{cookie:login.cookie})).status,200);

 const appHtml=await (await fetch(base+'/app/',{headers:{cookie:login.cookie}})).text();
 assert.ok(appHtml.includes('id="repeatDialog"'),'repeatDialog markup present');
 assert.ok(appHtml.includes('id="choiceDialog"'),'choiceDialog markup present');
 assert.ok(appHtml.includes('id="timeKeypad"'),'timeKeypad markup present');
 assert.ok(appHtml.includes('server.css?v=20261209c'),'cache-busting version query present');
 const appJs=await (await fetch(base+'/app/app.js')).text();
 assert.ok(appJs.includes('accountUserName')&&!appJs.includes("${esc(t('hello'))}, ${esc(name)} ☀"),'clean header name and home greeting removed');
 assert.ok(appJs.includes('msg-tab-top')&&appJs.includes('msg-tab-label'),'even message tabs markup present');
 assert.ok(appJs.includes("const serKey='ser:'+sk")&&appJs.includes('key:serKey'),'one-click series alert dismissal present');
 assert.ok(appJs.includes('patchLiveMessagesDOM')&&appJs.includes('sendInstantChatMessage'),'in-place live chat DOM patching present');
 assert.ok(appJs.includes('mobileRailToggle')&&appJs.includes('toggleMobileRail'),'mobile left rail expand/collapse toggle present');
 const bridgeJs=await (await fetch(base+'/app/bridge.js')).text();
 assert.ok(bridgeJs.includes("new EventSource('/api/stream')")&&bridgeJs.includes('sendInstantChatMessage'),'live SSE stream and instant message sender present');
 const appCss=await (await fetch(base+'/app/server.css')).text();
 assert.ok(appCss.includes('#accountUserName')&&appCss.includes('color: var(--theme-accent) !important')&&appCss.includes('select#pickerYear')&&appCss.includes('.msg-tab-label'),'theme-colored header name, widened year frame & msg-tab-label styles present');
 assert.ok(appCss.includes('themeSheetSlideUp')&&appCss.includes('scroll-snap-type: x mandatory')&&appCss.includes('#themeDialog::backdrop'),'swipeable bottom theme sheet CSS without blur present');
 assert.ok(appCss.includes('body > aside.is-rail-expanded')&&appCss.includes('#mobileRailToggle'),'mobile-only left rail CSS present');
 const themesJs=await (await fetch(base+'/app/themes.js')).text();
 assert.ok(themesJs.includes('theme-bottom-sheet')&&themesJs.includes('themePrev')&&themesJs.includes('themeNext')&&themesJs.includes('stepTheme')&&themesJs.includes('dialog.show()'),'swipeable bottom theme picker JS present');

 // Тест мгновенной доставки в группу по SSE всем участникам и отсутствия само-уведомлений/дублей у отправителя
 const openSseCollector=async(cookie)=>{
  const ac=new AbortController();
  const resp=await fetch(base+'/api/stream',{headers:{cookie},signal:ac.signal});
  assert.equal(resp.status,200);
  const events=[];
  const reader=resp.body.getReader();
  const dec=new TextDecoder();
  let buf='';
  const pump=(async()=>{
   try{
    while(true){
     const {done,value}=await reader.read();
     if(done)break;
     buf+=dec.decode(value,{stream:true});
     let idx;
     while((idx=buf.indexOf('\n\n'))>=0){
      const chunk=buf.slice(0,idx);
      buf=buf.slice(idx+2);
      const dataLine=chunk.split('\n').find(l=>l.startsWith('data: '));
      if(dataLine)events.push(JSON.parse(dataLine.slice(6)));
     }
    }
   }catch{}
  })();
  return{events,close:()=>{ac.abort();return pump}};
 };
 const parentStream=await openSseCollector(parent);
 const pupilStream=await openSseCollector(pupil);
 const outsiderStream=await openSseCollector(second);
 try{
  const send1=await request('messages',{cookie:login.cookie,body:{id:'message-live-1',groupId:group,text:'Всем привет на репетиции!'}});
  assert.equal(send1.status,201,'coach instant message created');
  // Повторная отправка с тем же id не создаёт дубликат
  const send1Dup=await request('messages',{cookie:login.cookie,body:{id:'message-live-1',groupId:group,text:'Всем привет на репетиции!'}});
  assert.equal(send1Dup.status,200,'idempotent retry creates no duplicate');
  assert.equal(send1Dup.json.data.messages.filter(m=>m.id==='message-live-1').length,1,'strictly 1 message in history');

  for(let attempt=0;attempt<25&&(parentStream.events.length===0||pupilStream.events.length===0);attempt++){
   await new Promise(r=>setTimeout(r,20));
  }
  assert.ok(parentStream.events.some(e=>e.msgId==='message-live-1'),'parent received instant SSE message event');
  assert.ok(pupilStream.events.some(e=>e.msgId==='message-live-1'),'student received instant SSE message event');
  assert.equal(outsiderStream.events.length,0,'outsider group received zero SSE events');

  // Android SyncJob отправителя НЕ получает своё собственное сообщение как входящее уведомление, а получатели получают
  const syncJobHeaders=(cookie)=>({cookie,'User-Agent':'OurStageNative/15 SyncJob'});
  const coachSyncJob=await (await fetch(base+'/api/state',{headers:syncJobHeaders(login.cookie)})).json();
  assert.equal(coachSyncJob.data.messages.some(m=>m.id==='message-live-1'),false,'coach SyncJob does NOT self-notify own message');
  const parentSyncJob=await (await fetch(base+'/api/state',{headers:syncJobHeaders(parent)})).json();
  assert.equal(parentSyncJob.data.messages.some(m=>m.id==='message-live-1'),true,'parent SyncJob DOES receive coach message');

  // Теперь родитель отвечает в группу: коуч и ученик получают, а сам родитель в SyncJob — нет
  const send2=await request('messages',{cookie:parent,body:{id:'message-live-2',groupId:group,text:'Спасибо, будем вовремя!'}});
  assert.equal(send2.status,201,'parent reply created');
  const parentSyncJobAfter=await (await fetch(base+'/api/state',{headers:syncJobHeaders(parent)})).json();
  assert.equal(parentSyncJobAfter.data.messages.some(m=>m.id==='message-live-2'),false,'parent SyncJob does NOT self-notify own message');
  const coachSyncJobAfter=await (await fetch(base+'/api/state',{headers:syncJobHeaders(login.cookie)})).json();
  assert.equal(coachSyncJobAfter.data.messages.some(m=>m.id==='message-live-2'),true,'coach SyncJob DOES receive parent reply');
 }finally{
  await Promise.all([parentStream.close(),pupilStream.close(),outsiderStream.close()]);
 }

 const dismissRes=await request('reminder-settings',{cookie:parent,method:'PUT',body:{dismissKey:`ser:${group}:series-rec-1`}});
 assert.equal(dismissRes.status,200);
 assert.ok(dismissRes.json.data.seenEventAlerts[`ser:${group}:series-rec-1`],'series dismissKey persisted for parent');
 assert.ok(appCss.includes('.choice-card-list')&&appCss.includes('.time-keypad-grid'),'themed select & keypad styles present');
 const themesCss=await (await fetch(base+'/app/themes.css')).text();
 for(const th of ['neo-studio','stage-glow','warm-family','nordic-light','aurora-glass','sage-olive','rose-ballet','soft-clay','emerald-lounge']){
  assert.ok(themesCss.includes(`html[data-stage-theme="${th}"] select option`),`theme option styled for ${th}`);
 }

 const curCoachState=(await request('state',{cookie:login.cookie})).json;
 const seriesOps=Array.from({length:52},(_,k)=>({entity:'event',value:{id:`evt-rec-${k}`,seriesId:'series-rec-1',group,title:'Еженедельная репетиция',type:'lesson',date:`2027-01-${String((k%28)+1).padStart(2,'0')}`,time:'17:30',endTime:'18:45',gather:'17:20'}}));
 const saveSeries=await request('state',{cookie:login.cookie,method:'PUT',body:{version:curCoachState.version,ops:seriesOps}});
 assert.equal(saveSeries.status,200,'52-event recurring series saved cleanly');
 assert.equal(saveSeries.json.data.events.filter(e=>e.seriesId==='series-rec-1').length,52);

 await request('logout',{cookie:login.cookie,body:{}});assert.equal((await request('workspace',{cookie:login.cookie})).status,401);
 console.log('PASS Dec 8 StepTogether + Calendar Repeat V3 + Hybrid Time Keypad + 9-Theme Choice Pickers!');
}finally{await app.close()}
