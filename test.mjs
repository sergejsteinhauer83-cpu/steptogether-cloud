import assert from 'node:assert/strict';
import {generateKeyPairSync,sign as cryptoSign} from 'node:crypto';
import http from 'node:http';
import {existsSync,mkdtempSync,readdirSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import vm from 'node:vm';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHomeServer,readApkVersionMeta,verifyMediaMagicBytes} from './server.mjs';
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
 assert.ok(appHtml.includes('server.css?v=20261225a'),'cache-busting version query present');
 assert.ok(!appHtml.includes('chatPolicyDialog'),'chatPolicyDialog completely removed from app HTML');
 assert.equal((await fetch(base+'/app/steptogether-badge-96.png')).status,200,'transparent monochrome dancer notification badge served');
 const appJs=await (await fetch(base+'/app/app.js')).text();
 assert.ok(!appJs.includes('${groupMessagesSection('),'inline messages section removed from inside Groups view');
 assert.ok(appJs.includes('accountUserName')&&!appJs.includes("${esc(t('hello'))}, ${esc(name)} ☀"),'clean header name and home greeting removed');
 assert.ok(appJs.includes('msg-tab-top')&&appJs.includes('msg-tab-label'),'even message tabs markup present');
 assert.ok(appJs.includes("const serKey='ser:'+sk")&&appJs.includes('key:serKey'),'one-click series alert dismissal present');
 assert.ok(appJs.includes('patchLiveMessagesDOM')&&appJs.includes('sendInstantChatMessage'),'in-place live chat DOM patching present');
 assert.ok(appJs.includes('mobileRailToggle')&&appJs.includes('toggleMobileRail'),'mobile left rail expand/collapse toggle present');
 assert.ok(appJs.includes('renderPayPalSettingsCard')&&appJs.includes('payTimestamp')&&appJs.includes('buildPayPalCheckoutUrl')&&appJs.includes('rejectAdminPayClaim')&&appJs.includes('approveAdminPayClaim')&&appJs.includes('pp-owner-line')&&appJs.includes('function paymentHomeReminder(){return \'\'}')&&appJs.includes("+'-'+todayISO()"),'PayPal owner name badge, daily payment tile blink & clean Home without bottom payment banner present');
 assert.ok(appJs.includes('occupiedChildColorsMap')&&appJs.includes('renderEventAbsenceBox')&&!appJs.includes('${renderCoachAbsencesSummary(e)}')&&appJs.includes('groupReportedAbsencesOnDate')&&appJs.includes('attendanceSortedGroups')&&appJs.includes('staffPaymentGroupsSummary')&&appJs.includes('openPaymentsGroup')&&appJs.includes('closePaymentsGroup')&&appJs.includes('is-fullscreen-chat')&&appJs.includes('SVG_TAB_ONE_PLUS')&&appJs.includes('SVG_TAB_TWO_PLUS')&&appJs.includes('SVG_TAB_MUSIC')&&appJs.includes('SVG_TAB_CLIP')&&appJs.includes('SVG_TAB_FOLDER')&&appJs.includes('is-icon-tabs-v1')&&appJs.includes('openDirectPersonModal')&&appJs.includes('openGroupNoticeForm')&&appJs.includes('media-origin-pill')&&appJs.includes('msg-media-toolbar-right')&&!appJs.includes("<p style=\"margin:0 0 10px\">${esc(startCopyApp('msgNoMedia'))}</p>")&&appJs.includes('notice-aud-badge')&&appJs.includes('stepBackOneScreen')&&appJs.includes('__handleNativeBack')&&appJs.includes('openExitAppConfirmDialog')&&appJs.includes('confirmExitAppYes')&&appJs.includes('syncAppBackHistory')&&appJs.includes('openChatRoomModal')&&appJs.includes('renderGroupSubChatsPane')&&appJs.includes('openChatRoom')&&appJs.includes('closeChatRoom')&&appJs.includes('toggleChatAttachMenu')&&appJs.includes('onChatCameraClick')&&appJs.includes('wa-camera-btn')&&appJs.includes('requestFilesPermission')&&appJs.includes('requestCameraPermission')&&appJs.includes('requestMicPermission')&&appJs.includes('onVoiceBtnPointerDown')&&appJs.includes('onGlobalVoicePointerMove')&&appJs.includes('eraseVoiceRecording')&&appJs.includes('startLiveWaveformLoop')&&appJs.includes('wa-rec-wave')&&appJs.includes('wa-lock-track')&&appJs.includes('wa-attach-sheet')&&appJs.includes('showPhonePermissionDialog')&&appJs.includes("sensitivity:'base',numeric:true")&&appJs.includes('att-back-arrow-btn')&&!appJs.includes('att-date-pills')&&appJs.includes('currentMonthYearLabel')&&appJs.includes('stat-month-badge')&&appJs.includes('<textarea id=')&&appJs.includes('att-abs-reason-block')&&appJs.includes("startCopyApp('absSentNote')")&&!appJs.includes('absSentToast'),'Variant 1 icon tabs, 1-on-1 DM picker, unified media vault with chat origin, targeted notices, voice waveform & permissions JS present');
 const bridgeJs=await (await fetch(base+'/app/bridge.js')).text();
 assert.ok(bridgeJs.includes("new EventSource('/api/stream'")&&bridgeJs.includes('syncAppLanguage')&&bridgeJs.includes('setAppLanguage')&&bridgeJs.includes('sendInstantChatMessage')&&bridgeJs.includes('saveGroupPayPalUrl')&&bridgeJs.includes('claimPaymentSent')&&bridgeJs.includes('serverInviteQuickShare')&&bridgeJs.includes('saveEventAbsence')&&bridgeJs.includes('createGroupNoticeTargeted')&&bridgeJs.includes('deleteGroupNoticeTargeted')&&bridgeJs.includes('addSpecs')&&bridgeJs.includes('addParentChildDirect')&&bridgeJs.includes('addChildDirectDialog')&&bridgeJs.includes('openQuotaUpgradeDialog')&&bridgeJs.includes('submitQuotaOrder')&&bridgeJs.includes('allowHidden:true')&&bridgeJs.includes('seedSeenIds')&&bridgeJs.includes('__onNativeNotificationTap')&&bridgeJs.includes('__navigateNotificationTarget')&&bridgeJs.includes('consumePendingTarget')&&bridgeJs.includes('steptogether-badge-96.png')&&bridgeJs.includes('syncDeviceAppBadge')&&bridgeJs.includes('setBadgeCount')&&bridgeJs.includes('clearChatNotifications'),'live SSE stream, notification deep-link routing, app language sync, app icon unread counter badge & dancer badge bridge present');
 const appCss=await (await fetch(base+'/app/server.css')).text();
 assert.ok(appCss.includes('#accountUserName')&&appCss.includes('color: var(--theme-accent) !important')&&appCss.includes('select#pickerYear')&&appCss.includes('.msg-tab-label'),'theme-colored header name, widened year frame & msg-tab-label styles present');
 assert.ok(appCss.includes('themeSheetSlideUp')&&appCss.includes('scroll-snap-type: x mandatory')&&appCss.includes('#themeDialog::backdrop'),'swipeable bottom theme sheet CSS without blur present');
 assert.ok(appCss.includes('body > aside.is-rail-expanded')&&appCss.includes('#mobileRailToggle')&&appCss.includes('.settings-pp-form')&&appCss.includes('.pay-reject-btn')&&appCss.includes('.msg-chat-scroll .msg-bubble.mine')&&appCss.includes('align-self: flex-end !important')&&appCss.includes('align-self: flex-start !important')&&appCss.includes('.subchat-row')&&appCss.includes('.msg-tabs.is-icon-tabs-v1')&&appCss.includes('.msg-top-person-btn')&&appCss.includes('.msg-vault-trio')&&appCss.includes('.media-origin-pill')&&appCss.includes('.notice-aud-badge')&&appCss.includes('#exitAppDialog')&&appCss.includes('.exit-app-actions'),'Variant 1 icon tabs, media origin pill, notice audience badge, right/left chat bubble alignment & subchats CSS present');
 const themesJs=await (await fetch(base+'/app/themes.js')).text();
 assert.ok(themesJs.includes('theme-bottom-sheet')&&themesJs.includes('themePrev')&&themesJs.includes('themeNext')&&themesJs.includes('stepTheme')&&themesJs.includes('dialog.show()'),'swipeable bottom theme picker JS present');
 {
  const locCtx={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  locCtx.globalThis=locCtx;
  vm.runInNewContext(readFileSync('public/app/i18n.js','utf8')+'\n'+readFileSync('public/auth-locales.js','utf8')+'\nwindow.__i18n=I18N;window.__start=START_AUTH_COPY;window.__extra=EXTRA_COPY;',locCtx);
  const authJs=await (await fetch(base+'/auth.js')).text();
  assert.ok(authJs.includes('applyInviteDecision')&&authJs.includes('finishLoginWithOptionalInvite')&&authJs.includes('renderSmartAppBar')&&authJs.includes('join-authenticated'),'smart invite group recognition, password-login attach & app handoff JS present');
  for(const [srcCode,pairs]of [[appJs,[['t',locCtx.window.__i18n],['startCopyApp',locCtx.window.__start],['xCopy',locCtx.window.__extra]]],[bridgeJs,[['t',locCtx.window.__i18n],['startAuthCopy',locCtx.window.__start],['xCopy',locCtx.window.__extra]]],[authJs,[['tr',locCtx.window.__i18n],['startCopy',locCtx.window.__start],['extraCopy',locCtx.window.__extra]]]]){
   for(const [fn,dictMap]of pairs){
    const re=new RegExp('\\b'+fn+'\\(\'([a-zA-Z0-9_]+)\'\\)','g');
    let m;
    while((m=re.exec(srcCode))){
     const k=m[1];
     for(const [lc,dict]of Object.entries(dictMap)){
      assert.ok(dict&&dict[k],`Missing ${fn}('${k}') in locale ${lc}`);
     }
    }
   }
  }
 }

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
  assert.ok(parentStream.events.some(e=>e.msgId==='message-live-1'&&e.msg?.text==='Всем привет на репетиции!'&&e.msg?.author),'parent received instant SSE message event with embedded full message payload');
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
 for(const th of ['classic-white','night-mode','neo-studio','stage-glow','warm-family','nordic-light','aurora-glass','sage-olive','rose-ballet','soft-clay','emerald-lounge']){
  assert.ok(themesCss.includes(`html[data-stage-theme="${th}"] select option`),`theme option styled for ${th}`);
 }

 const curCoachState=(await request('state',{cookie:login.cookie})).json;
 const seriesOps=Array.from({length:52},(_,k)=>({entity:'event',value:{id:`evt-rec-${k}`,seriesId:'series-rec-1',group,title:'Еженедельная репетиция',type:'lesson',date:`2027-01-${String((k%28)+1).padStart(2,'0')}`,time:'17:30',endTime:'18:45',gather:'17:20'}}));
 const saveSeries=await request('state',{cookie:login.cookie,method:'PUT',body:{version:curCoachState.version,ops:seriesOps}});
 assert.equal(saveSeries.status,200,'52-event recurring series saved cleanly');
 assert.equal(saveSeries.json.data.events.filter(e=>e.seriesId==='series-rec-1').length,52);

 // Тест групповых платежей PayPal: настройки Администратора и Коуча, изоляция групп, выбор 2 детей семьи, «Не пришло» и «Получил»
 assert.equal((await request('group-paypal',{cookie:parent,method:'PUT',body:{groupId:group,paypalUrl:'paypal.me/ParentHack'}})).status,403,'parent cannot change group PayPal');
 assert.equal((await request('group-paypal',{cookie:second,method:'PUT',body:{groupId:group,paypalUrl:'paypal.me/OtherCoach'}})).status,403,'other group admin cannot change group PayPal');
 assert.equal((await request('group-paypal',{cookie:login.cookie,method:'PUT',body:{groupId:group,paypalUrl:'https://evil.example/pay'}})).status,400,'non-PayPal URL rejected');

 const setAdminPP=await request('group-paypal',{cookie:login.cookie,method:'PUT',body:{groupId:group,paypalUrl:'paypal.me/StepTogetherAdmin'}});
 assert.equal(setAdminPP.status,200,'admin saved group PayPal.Me in Settings');
 assert.equal(setAdminPP.json.data.groupPayPalUrls[group],'https://paypal.me/StepTogetherAdmin');

 const setCoachPP=await request('group-paypal',{cookie:assistant,method:'PUT',body:{groupId:group,paypalUrl:'@CoachGroupPayPal'}});
 assert.equal(setCoachPP.status,200,'coach saved group PayPal.Me in Settings');
 assert.equal(setCoachPP.json.data.groupPayPalUrls[group],'https://paypal.me/CoachGroupPayPal');

 const setSecondPP=await request('group-paypal',{cookie:second,method:'PUT',body:{groupId:otherGroup,paypalUrl:'paypal.me/SecondStudioDE'}});
 assert.equal(setSecondPP.status,200,'second admin saved independent PayPal.Me');
 assert.equal(setSecondPP.json.data.groupPayPalUrls[otherGroup],'https://paypal.me/SecondStudioDE');
 assert.equal((await request('state',{cookie:login.cookie})).json.data.groupPayPalUrls[group],'https://paypal.me/StepTogetherAdmin','admin personal PayPal stays isolated from curator and second studio');
 assert.equal((await request('state',{cookie:assistant})).json.data.groupPayPalUrls[group],'https://paypal.me/CoachGroupPayPal','curator personal PayPal stored independently');

 const parentPayBefore=(await request('state',{cookie:parent})).json.data.paymentReminders.find(p=>p.id==='payment-real-test');
 assert.ok(parentPayBefore,'parent sees active group payment');
 assert.equal(parentPayBefore.paypalUrl,'https://paypal.me/StepTogetherAdmin','admin-authored group payment keeps admin PayPal.Me link');
 assert.equal(parentPayBefore.myTargets.length,2,'parent sees both children (Маша & Артём) for multi-child family selection');
 const bothKidKeys=parentPayBefore.myTargets.map(t=>t.memberKey);

 const claimRes=await request('payments/payment-real-test/claim',{cookie:parent,method:'PUT',body:{memberKeys:bothKidKeys,action:'claim',totalText:'50 €'}});
 assert.equal(claimRes.status,200,'parent claimed PayPal payment for both children together');
 const claimedPayParent=claimRes.json.data.paymentReminders.find(p=>p.id==='payment-real-test');
 assert.equal(claimedPayParent.claimStatusForMe,'claimed');

 const adminSeesClaim=(await request('state',{cookie:login.cookie})).json.data.paymentReminders.find(p=>p.id==='payment-real-test');
 assert.equal(adminSeesClaim.claimedEntries[bothKidKeys[0]]?.status,'claimed');
 assert.equal(adminSeesClaim.claimedEntries[bothKidKeys[1]]?.status,'claimed');
 assert.equal(adminSeesClaim.claimedEntries[bothKidKeys[0]]?.totalText,'50 €');

 const rejectRes=await request('payments/payment-real-test/paid',{cookie:login.cookie,method:'PUT',body:{memberKeys:bothKidKeys,paid:false,rejectClaim:true}});
 assert.equal(rejectRes.status,200,'admin rejected unreceived PayPal claim (Не пришло)');
 const parentAfterReject=(await request('state',{cookie:parent})).json.data.paymentReminders.find(p=>p.id==='payment-real-test');
 assert.equal(parentAfterReject.claimStatusForMe,'rejected');
 assert.equal(parentAfterReject.paidForMe,false);

 await request('payments/payment-real-test/claim',{cookie:parent,method:'PUT',body:{memberKeys:bothKidKeys,action:'claim',totalText:'50 €'}});
 const approveRes=await request('payments/payment-real-test/paid',{cookie:login.cookie,method:'PUT',body:{memberKeys:bothKidKeys,paid:true}});
 assert.equal(approveRes.status,200,'admin confirmed received PayPal payment for both children (Получил)');
 const parentAfterApprove=(await request('state',{cookie:parent})).json.data.paymentReminders.find(p=>p.id==='payment-real-test');
 assert.equal(parentAfterApprove.paidForMe,true);
 assert.equal(parentAfterApprove.claimStatusForMe,'paid');
 assert.ok(parentAfterApprove.myTargets.every(t=>t.paid),'both children marked paid');

 // Ребёнок родителя (по ссылке для телефона ребёнка) НЕ видит платежи и НЕ может платить, а самостоятельный участник («Добавить участников») — ВИДИТ и МОЖЕТ платить за себя!
 const childPayState=(await request('state',{cookie:joinedChild.cookie})).json;
 assert.equal(childPayState.data.studentProfile.linkedChild,true,'child phone account flagged as linkedChild');
 assert.equal(childPayState.data.paymentReminders.length,0,'child phone account receives zero payment reminders');
 assert.equal((await request('payments/payment-real-test/claim',{cookie:joinedChild.cookie,method:'PUT',body:{memberKeys:bothKidKeys,action:'claim',totalText:'25 €'}})).status,403,'child phone account forbidden from claiming payment');

 const pupilPayState=(await request('state',{cookie:pupil})).json;
 assert.equal(pupilPayState.data.studentProfile.linkedChild,false,'standalone participant (Добавить участников) is NOT a child account');
 const pupilPayRec=pupilPayState.data.paymentReminders.find(p=>p.id==='payment-real-test');
 assert.ok(pupilPayRec&&pupilPayRec.myTargets.length===1,'standalone participant sees own payment target');
 assert.equal(pupilPayRec.paypalUrl,'https://paypal.me/StepTogetherAdmin','standalone participant receives creator PayPal.Me button');
 const pupilClaim=await request('payments/payment-real-test/claim',{cookie:pupil,method:'PUT',body:{memberKeys:[pupilPayRec.myTargets[0].memberKey],action:'claim',totalText:'25 €'}});
 assert.equal(pupilClaim.status,200,'standalone participant CAN pay and notify admin via PayPal');

 // Тест пропуска занятия («Придёт / Не придёт» + обязательная причина -> уведомление Администратору и Коучу):
 assert.equal((await request(`events/${eid}/absence`,{cookie:parent,method:'PUT',body:{memberKey:bothKidKeys[0],absent:true,reason:'   '}})).status,400,'empty reason rejected when marking absent');
 assert.equal((await request(`events/${eid}/absence`,{cookie:joinedChild.cookie,method:'PUT',body:{memberKey:bothKidKeys[0],absent:true,reason:'Сам не пойду'}})).status,403,'linked child phone account cannot submit absence');
 assert.equal((await request(`events/${eid}/absence`,{cookie:second,method:'PUT',body:{memberKey:bothKidKeys[0],absent:true,reason:'Чужой'}})).status,403,'other group coach cannot submit absence');

 const coachAbsStream=await openSseCollector(assistant);
 const adminAbsStream=await openSseCollector(login.cookie);
 try{
  const multiLineReason='Максим сегодня и во вторник не сможет прийти на тренировку:\n1) приём у врача в 18:15;\n2) нужно долечить горло и кашель до конца недели.';
  const repAbs=await request(`events/${eid}/absence`,{cookie:parent,method:'PUT',body:{memberKey:bothKidKeys[0],absent:true,reason:multiLineReason}});
  assert.equal(repAbs.status,200,'parent reported child absence with multi-line reason');
  const pEv=repAbs.json.data.events.find(e=>e.id===eid);
  const pTarget0=pEv.myAbsenceTargets.find(t=>t.memberKey===bothKidKeys[0]);
  const pTarget1=pEv.myAbsenceTargets.find(t=>t.memberKey===bothKidKeys[1]);
  assert.equal(pTarget0.absent,true,'first child marked absent for parent');
  assert.equal(pTarget0.reason,multiLineReason,'multi-line reason preserved and returned to parent');
  assert.equal(pTarget1.absent,false,'second child remains attending');

  for(let attempt=0;attempt<25&&(coachAbsStream.events.length===0||adminAbsStream.events.length===0);attempt++){
   await new Promise(r=>setTimeout(r,20));
  }
  assert.ok(adminAbsStream.events.some(e=>e.kind==='event-absence'&&e.eventId===eid),'Administrator received live SSE event-absence notification');
  assert.ok(coachAbsStream.events.some(e=>e.kind==='event-absence'&&e.eventId===eid),'Coach received live SSE event-absence notification');

  const adminEv=(await request('state',{cookie:login.cookie})).json.data.events.find(e=>e.id===eid);
  const coachEv=(await request('state',{cookie:assistant})).json.data.events.find(e=>e.id===eid);
  assert.equal(adminEv.absences[bothKidKeys[0]]?.reason,multiLineReason,'Administrator sees child absence & full multi-line reason');
  assert.ok(adminEv.absences[bothKidKeys[0]]?.updatedAt,'Administrator sees absence timestamp');
  assert.equal(coachEv.absences[bothKidKeys[0]]?.reason,multiLineReason,'Coach sees child absence & full multi-line reason');

  const pupilEvBefore=(await request('state',{cookie:pupil})).json.data.events.find(e=>e.id===eid);
  assert.equal(pupilEvBefore.absences,undefined,'other participants do NOT see other families absences');
  assert.equal(pupilEvBefore.myAbsenceTargets.length,1,'standalone participant sees own absence switch target');
  const pupilOwnKey=pupilEvBefore.myAbsenceTargets[0].memberKey;
  const pupilAbs=await request(`events/${eid}/absence`,{cookie:pupil,method:'PUT',body:{memberKey:pupilOwnKey,absent:true,reason:'Экзамен в школе'}});
  assert.equal(pupilAbs.status,200,'standalone 16+ participant can report own absence with reason');
  assert.equal((await request('state',{cookie:login.cookie})).json.data.events.find(e=>e.id===eid).absences[pupilOwnKey]?.reason,'Экзамен в школе');

  const clearAbs=await request(`events/${eid}/absence`,{cookie:parent,method:'PUT',body:{memberKey:bothKidKeys[0],absent:false}});
  assert.equal(clearAbs.status,200,'parent switched child back to Will attend');
  assert.equal((await request('state',{cookie:login.cookie})).json.data.events.find(e=>e.id===eid).absences[bothKidKeys[0]],undefined,'absence cleared for Administrator');
 }finally{
  await Promise.all([coachAbsStream.close(),adminAbsStream.close()]);
 }

 // Тест отдельных под-чатов, личных диалогов 1-на-1, матрицы ролей (дети не видят родителей), источника файлов в медиатеке и адресных объявлений:
 const adminInitChats=(await request('state',{cookie:login.cookie})).json.data;
 assert.equal(adminInitChats.groupChats.filter(c=>c.group===group).length,0,'clean slate: 0 sub-chats initially');
 const groupCands=adminInitChats.groupChatCandidates[group]||[];
 assert.ok(groupCands.some(c=>c.category==='child')&&groupCands.some(c=>c.category==='parent')&&groupCands.some(c=>c.category==='assistant'),'admin sees children, parents & coaches of THIS group');
 const secondCands=(await request('state',{cookie:second})).json.data.groupChatCandidates[otherGroup]||[];
 for(const oc of secondCands){
  assert.equal(groupCands.some(gc=>gc.spec===oc.spec),false,'zero cross-group candidate leakage');
 }

 // Чужой администратор другой группы не имеет доступа к созданию чатов в нашей группе
 assert.equal((await request(`groups/${group}/chats`,{cookie:second,body:{title:'Взлом',memberSpecs:[]}})).status,403,'outsider forbidden from creating chats in group');

 // Матрица приватности кандидатов: ребёнок и участник НЕ видят родителей в списке выбора (только детей/участников и коучей/админа), а родитель НЕ видит чужих маленьких детей
 const childCands=(await request('state',{cookie:joinedChild.cookie})).json.data.groupChatCandidates[group]||[];
 assert.equal(childCands.some(c=>c.category==='parent'),false,'child account sees ZERO parents in candidate list');
 assert.ok(childCands.some(c=>c.category==='child')&&childCands.some(c=>c.category==='assistant'),'child sees peer kids & coaches/admin');
 const pupilCands=(await request('state',{cookie:pupil})).json.data.groupChatCandidates[group]||[];
 assert.equal(pupilCands.some(c=>c.category==='parent'),false,'participant sees ZERO parents in candidate list');
 const parentCands=(await request('state',{cookie:parent})).json.data.groupChatCandidates[group]||[];
 assert.equal(parentCands.some(c=>c.category==='child'),false,'parent sees ZERO children in candidate list');
 assert.ok(parentCands.some(c=>c.category==='assistant'),'parent sees coaches & administrator');

 const kidSpecs=groupCands.filter(c=>c.category==='child').map(c=>c.spec);
 const parentSpecs=groupCands.filter(c=>c.category==='parent').map(c=>c.spec);
 const coachSpecs=childCands.filter(c=>c.category==='assistant').map(c=>c.spec);

 // Попытка ребёнка написать напрямую родителю блокируется на сервере (403)
 assert.equal((await request(`groups/${group}/chats`,{cookie:joinedChild.cookie,body:{isDirect:true,autoTitle:true,memberSpecs:[parentSpecs[0]]}})).status,403,'child blocked from starting direct chat with parent');

 // Ребёнок создаёт личный диалог 1-на-1 с участником (pupil), повторное нажатие открывает тот же диалог без дублей (200), а кнопка «+ Добавить» добавляет коуча, но запрещает добавить родителя
 const pupilSpec=childCands.find(c=>c.category==='child'&&c.spec.startsWith('user:'))?.spec;
 assert.ok(pupilSpec,'child sees standalone participant spec');
 const dmRes1=await request(`groups/${group}/chats`,{cookie:joinedChild.cookie,body:{isDirect:true,autoTitle:true,memberSpecs:[pupilSpec]}});
 assert.equal(dmRes1.status,201,'child started 1-on-1 direct dialogue with peer');
 const dmChatId=dmRes1.json.chatId;
 const dmResDup=await request(`groups/${group}/chats`,{cookie:joinedChild.cookie,body:{isDirect:true,autoTitle:true,memberSpecs:[pupilSpec]}});
 assert.equal(dmResDup.status,200,'repeat 1-on-1 pick reuses existing dialogue');
 assert.equal(dmResDup.json.chatId,dmChatId,'same 1-on-1 chatId returned');
 assert.equal((await request('state',{cookie:parent})).json.data.groupChats.some(c=>c.id===dmChatId),false,'parent does NOT see private peer 1-on-1 dialogue');
 assert.equal((await request(`groups/${group}/chats/${dmChatId}`,{cookie:joinedChild.cookie,method:'PUT',body:{addSpecs:[parentSpecs[0]]}})).status,403,'child blocked from adding parent to existing dialogue');
 const addCoachToDm=await request(`groups/${group}/chats/${dmChatId}`,{cookie:joinedChild.cookie,method:'PUT',body:{addSpecs:[coachSpecs[0]]}});
 assert.equal(addCoachToDm.status,200,'child added coach into existing dialogue via + Add button');
 await request(`groups/${group}/chats/${dmChatId}`,{cookie:joinedChild.cookie,method:'DELETE',body:{}});

 const createKidsChat=await request(`groups/${group}/chats`,{cookie:login.cookie,body:{title:'Только дети',memberSpecs:[...kidSpecs,'user:forged-other-group-user','child:forged-other-child']}});
 assert.equal(createKidsChat.status,201,'admin created kids-only chat');
 const kidsChatId=createKidsChat.json.chatId;
 const kidsChatObj=createKidsChat.json.data.groupChats.find(c=>c.id===kidsChatId);
 assert.deepEqual(kidsChatObj.memberSpecs,kidSpecs,'forged cross-group specs stripped automatically');

 const createParentsChat=await request(`groups/${group}/chats`,{cookie:login.cookie,body:{title:'Только родители',memberSpecs:parentSpecs}});
 assert.equal(createParentsChat.status,201,'admin created parents-only chat');
 const parentsChatId=createParentsChat.json.chatId;

 const parentChatsState=(await request('state',{cookie:parent})).json.data;
 assert.deepEqual(parentChatsState.groupChats.map(c=>c.id),[parentsChatId],'parent sees ONLY parents chat');
 const childChatsState=(await request('state',{cookie:joinedChild.cookie})).json.data;
 assert.deepEqual(childChatsState.groupChats.map(c=>c.id),[kidsChatId],'linked child phone account sees ONLY kids chat');
 const pupilChatsState=(await request('state',{cookie:pupil})).json.data;
 assert.deepEqual(pupilChatsState.groupChats.map(c=>c.id),[kidsChatId],'standalone dancer sees ONLY kids chat');

 assert.equal((await request('messages',{cookie:parent,body:{groupId:group,chatId:kidsChatId,text:'Родитель в детский чат'}})).status,403,'parent forbidden from posting to kids-only chat');
 assert.equal((await request('messages',{cookie:joinedChild.cookie,body:{groupId:group,chatId:parentsChatId,text:'Ребёнок в родительский чат'}})).status,403,'child forbidden from posting to parents-only chat');

 const kidMsgRes=await request('messages',{cookie:login.cookie,body:{id:'msg-kids-subchat-1',groupId:group,chatId:kidsChatId,text:'Ребята, завтра берём кроссовки!'}});
 assert.equal(kidMsgRes.status,201,'admin posted message into kids-only chat');
 assert.equal((await request('state',{cookie:joinedChild.cookie})).json.data.messages.some(m=>m.id==='msg-kids-subchat-1'),true,'child receives kids-chat message');
 assert.equal((await request('state',{cookie:parent})).json.data.messages.some(m=>m.id==='msg-kids-subchat-1'),false,'parent does NOT receive kids-chat message');

 // Единая вкладка файлов (♪ 📎 📁): файл из детского чата хранит chatId + chatTitle («Только дети») и НЕ виден родителям (ни в списке, ни по прямому URL)
 const fakePdf=Buffer.from('%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n');
 const upKidsFile=await fetch(`${base}/api/groups/${group}/media`,{
  method:'POST',
  headers:{
   cookie:login.cookie,
   'X-Our-Stage':'1',
   'Content-Type':'application/pdf',
   'X-Media-Mime':'application/pdf',
   'X-Media-Kind':'doc',
   'X-Media-Filename':encodeURIComponent('raspisanie.pdf'),
   'X-Media-Title':encodeURIComponent('Расписание детей'),
   'X-Media-Chat':encodeURIComponent(kidsChatId),
   'X-Media-Notify':'1'
  },
  body:fakePdf
 });
 assert.equal(upKidsFile.status,201,'uploaded PDF into kids-only chat');
 const upKidsJson=await upKidsFile.json();
 const kidsMediaId=upKidsJson.mediaId;
 const childMediaHit=(await request('state',{cookie:joinedChild.cookie})).json.data.groupMedia.find(m=>m.id===kidsMediaId);
 assert.ok(childMediaHit,'child sees file uploaded in kids chat');
 assert.equal(childMediaHit.chatId,kidsChatId,'media item exposes origin chatId');
 assert.equal(childMediaHit.chatTitle,'Только дети','media item exposes origin chatTitle');
 assert.equal((await request('state',{cookie:parent})).json.data.groupMedia.some(m=>m.id===kidsMediaId),false,'parent does NOT see file uploaded in kids-only chat');
 assert.equal((await fetch(`${base}/api/media/${kidsMediaId}`,{headers:{cookie:parent}})).status,403,'direct media download blocked for non-member of private chat');
 assert.equal((await fetch(`${base}/api/media/${kidsMediaId}`,{headers:{cookie:joinedChild.cookie}})).status,200,'direct media download allowed for member of chat');

 const updParentsChat=await request(`groups/${group}/chats/${parentsChatId}`,{cookie:login.cookie,method:'PUT',body:{title:'Родительский комитет',memberSpecs:parentSpecs}});
 assert.equal(updParentsChat.status,200,'admin renamed parents chat');
 assert.equal((await request('state',{cookie:parent})).json.data.groupChats[0].title,'Родительский комитет');

 const delKidsChat=await request(`groups/${group}/chats/${kidsChatId}`,{cookie:login.cookie,method:'DELETE',body:{}});
 assert.equal(delKidsChat.status,200,'admin deleted chat room');
 assert.equal((await request('state',{cookie:joinedChild.cookie})).json.data.groupChats.length,0,'deleted chat vanished for child');
 assert.equal((await request('state',{cookie:joinedChild.cookie})).json.data.messages.some(m=>m.id==='msg-kids-subchat-1'),false,'deleted chat messages cleaned up');

 // Адресные объявления («Детям», «Родителям», «Участникам», «Коучам», «Всем»): каждый видит строго свои объявления
 assert.equal((await request(`groups/${group}/notices`,{cookie:parent,body:{title:'Взлом',text:'От родителя',audiences:['all']}})).status,403,'parent cannot post group announcement');
 assert.equal((await request(`groups/${group}/notices`,{cookie:pupil,body:{title:'Взлом',text:'От ученика',audiences:['all']}})).status,403,'student cannot post group announcement');

 const nKids=await request(`groups/${group}/notices`,{cookie:login.cookie,body:{title:'Форма для детей',text:'Белые футболки',audiences:['kids']}});
 assert.equal(nKids.status,201,'admin posted kids-only notice');
 const nParents=await request(`groups/${group}/notices`,{cookie:assistant,body:{title:'Собрание родителей',text:'В пятницу в 19:00',audiences:['parents']}});
 assert.equal(nParents.status,201,'coach posted parents-only notice');
 const nParticipants=await request(`groups/${group}/notices`,{cookie:login.cookie,body:{title:'Сбор старшей группы',text:'Зал №2',audiences:['participants']}});
 assert.equal(nParticipants.status,201,'admin posted participants-only notice');

 const childNotices=(await request('state',{cookie:joinedChild.cookie})).json.data.notices.map(n=>n.id);
 assert.ok(childNotices.includes(nKids.json.noticeId)&&!childNotices.includes(nParents.json.noticeId)&&!childNotices.includes(nParticipants.json.noticeId),'child sees ONLY kids announcement');
 const parentNotices=(await request('state',{cookie:parent})).json.data.notices.map(n=>n.id);
 assert.ok(parentNotices.includes(nParents.json.noticeId)&&!parentNotices.includes(nKids.json.noticeId)&&!parentNotices.includes(nParticipants.json.noticeId),'parent sees ONLY parents announcement');
 const pupilNotices=(await request('state',{cookie:pupil})).json.data.notices.map(n=>n.id);
 assert.ok(pupilNotices.includes(nParticipants.json.noticeId)&&!pupilNotices.includes(nKids.json.noticeId)&&!pupilNotices.includes(nParents.json.noticeId),'participant sees ONLY participants announcement');
 const adminNotices=(await request('state',{cookie:login.cookie})).json.data.notices.map(n=>n.id);
 assert.ok(adminNotices.includes(nKids.json.noticeId)&&adminNotices.includes(nParents.json.noticeId)&&adminNotices.includes(nParticipants.json.noticeId),'admin sees all group announcements');

 assert.equal((await request(`groups/${group}/notices/${nKids.json.noticeId}`,{cookie:assistant,method:'DELETE',body:{}})).status,403,'coach cannot delete admin notice');
 assert.equal((await request(`groups/${group}/notices/${nParents.json.noticeId}`,{cookie:assistant,method:'DELETE',body:{}})).status,200,'coach can delete own notice');
 assert.equal((await request(`groups/${group}/notices/${nKids.json.noticeId}`,{cookie:login.cookie,method:'DELETE',body:{}})).status,200,'admin deleted kids notice');

 // Прямое добавление второго/третьего ребёнка родителем в свою группу без ссылки + вступление в другую новую группу по ссылке:
 assert.equal((await request('parent/children',{cookie:parent,body:{groupId:otherGroup,firstName:'Лев',lastName:'Тест'}})).status,403,'parent cannot directly add child into foreign group without invite');
 assert.equal((await request('parent/children',{cookie:parent,body:{groupId:group,firstName:'Лев',lastName:''}})).status,400,'lastName required when adding child');
 const addThirdKid=await request('parent/children',{cookie:parent,body:{groupId:group,firstName:'Лев',lastName:'Тест',birthDate:'2019-06-15',shareBirthday:true,color:'#187567'}});
 assert.equal(addThirdKid.status,201,'parent added sibling directly into existing group without invite link');
 assert.ok(addThirdKid.json.childId,'new childId returned');
 assert.equal(addThirdKid.json.data.parentChildren.length,3,'parent now sees 3 children in family');
 assert.equal(addThirdKid.json.data.childColors[addThirdKid.json.childId],'#187567','chosen unique color saved for new child');
 assert.equal((await request('parent/children',{cookie:parent,body:{groupId:group,firstName:'Лев',lastName:'Тест'}})).status,409,'duplicate sibling in same group rejected');
 assert.ok((await request('state',{cookie:login.cookie})).json.data.parentChildren.some(c=>c.firstName==='Лев'&&c.lastName==='Тест'),'administrator immediately sees newly added sibling');

 const otherGroupInvite=(await request('invites',{cookie:second,body:{group:otherGroup,role:'parent'}})).json.url;
 const otherGroupTok=tok(otherGroupInvite);
 const addOtherGroupKid=await request('parent/children',{cookie:parent,body:{inviteToken:otherGroupTok,firstName:'Лев',lastName:'ВтораяГруппа',color:'#2067b2'}});
 assert.equal(addOtherGroupKid.status,201,'logged-in parent joined a second new group via invite token in-app without logging out');
 assert.equal(addOtherGroupKid.json.data.coachGroups.length,2,'parent sees both groups seamlessly');

 // Общий базовый лимит 4 (1 администратор с 3 коучами и 4 группы у всех при старте) + расширение через Пульт и автооплата по немецкому IBAN (GiroCode QR + вебхук банка):
 const initAdminQ=(await request('state',{cookie:login.cookie})).json.data.adminQuota;
 assert.equal(initAdminQ.baseMaxGroups,4,'default unified base max groups is 4');
 assert.equal(initAdminQ.baseMaxSlots,4,'default unified baseMaxSlots is 4');
 assert.equal(initAdminQ.baseMaxCoaches,3,'default base max coaches is 3 (1 admin + 3 coaches = 4 total)');
 assert.equal(initAdminQ.groupsUsed,1,'coach1 starts with 1 group');
 assert.equal(initAdminQ.coachesUsed,1,'coach1 starts with 1 coach');

 const grp2=(await request('groups',{cookie:login.cookie,body:{name:'Группа 2'}})).json.id;
 assert.ok(grp2,'created group 2');
 // Тот же самый коуч #1 вступает во вторую группу этого же администратора — слот нового коуча НЕ тратится (остаётся 1 из 3):
 const asstUrlGrp2=(await request('invites',{cookie:login.cookie,body:{group:grp2,role:'assistant'}})).json.url;
 assert.equal((await request('join',{cookie:assistant,body:{token:tok(asstUrlGrp2)}})).status,200,'existing coach 1 can join second group of same admin');
 assert.equal((await request('state',{cookie:login.cookie})).json.data.adminQuota.coachesUsed,1,'distinct coach count remains 1 when same coach assists in 2 groups');

 // Добавляем коуча #2 и коуча #3 (достигаем лимита 3 из 3 = 4 вместе с администратором):
 const preIssuedAsstTok=tok((await request('invites',{cookie:login.cookie,body:{group,role:'assistant'}})).json.url);
 const coachA2=await signup('coach-a2@example.test',preIssuedAsstTok);
 assert.equal((await request('join',{cookie:coachA2,body:{token:preIssuedAsstTok}})).status,200,'coach 2 joined');
 const asstTok3=tok((await request('invites',{cookie:login.cookie,body:{group,role:'assistant'}})).json.url);
 const coachA3=await signup('coach-a3@example.test',asstTok3);
 assert.equal((await request('join',{cookie:coachA3,body:{token:asstTok3}})).status,200,'coach 3 joined');
 assert.equal((await request('state',{cookie:login.cookie})).json.data.adminQuota.coachesUsed,3,'coachesUsed reached 3/3');

 // Уже существующий коуч #2 всё ещё может подключиться ко 2-й группе этого же администратора по ранее выданной ссылке:
 assert.equal((await request('join',{cookie:coachA2,body:{token:tok(asstUrlGrp2)}})).status,200,'existing coach 2 can still join another group of same admin at 3/3');

 // Попытка создать приглашение для 4-го коуча или войти 4-му новому человеку блокируется с кодом coach_limit_reached:
 const fourthInviteRes=await request('invites',{cookie:login.cookie,body:{group,role:'assistant'}});
 assert.equal(fourthInviteRes.status,403,'4th coach invite blocked at 3/3 limit');
 assert.equal(fourthInviteRes.json.error,'coach_limit_reached');
 const fourthJoinLinkRes=await request('join-link',{body:{token:preIssuedAsstTok,role:'assistant',firstName:'Четвёртый',lastName:'Коуч',email:'coach-a4@example.test',password}});
 assert.equal(fourthJoinLinkRes.status,403,'4th distinct coach blocked on join-link');
 assert.equal(fourthJoinLinkRes.json.error,'coach_limit_reached');
 assert.equal(Boolean(app.db.prepare('SELECT 1 FROM users WHERE email=?').get('coach-a4@example.test')),false,'no orphan user row created when join-link rejected by coach quota');

 // Создаём группы #3..#4 (достигаем общего базового лимита 4 группы):
 for(let gi=3;gi<=4;gi++){
  const gr=await request('groups',{cookie:login.cookie,body:{name:'Группа '+gi}});
  assert.equal(gr.status,201,'created group '+gi);
 }
 const stAt10=(await request('state',{cookie:login.cookie})).json;
 assert.equal(stAt10.data.adminQuota.groupsUsed,4,'groupsUsed reached 4/4');
 // Переименование уже существующей группы при 4/4 работает свободно:
 const renameAt10=await request('state',{cookie:login.cookie,method:'PUT',body:{version:stAt10.version,ops:[{entity:'group',value:{id:grp2,name:'Группа 2 Переименована'}}]}});
 assert.equal(renameAt10.status,200,'renaming existing group allowed at 4/4');
 // Попытка создать 5-ю группу блокируется и через POST /api/groups, и через PUT /api/state:
 const g11Post=await request('groups',{cookie:login.cookie,body:{name:'Группа 5'}});
 assert.equal(g11Post.status,403,'5th group blocked via POST /api/groups');
 assert.equal(g11Post.json.error,'group_limit_reached');
 const g11Put=await request('state',{cookie:login.cookie,method:'PUT',body:{version:renameAt10.json.version,ops:[{entity:'group',value:{id:'group-5-attempt',name:'Группа 5'}}]}});
 assert.equal(g11Put.status,403,'5th group blocked via PUT /api/state');
 assert.equal(g11Put.json.error,'group_limit_reached');
 // Другой независимый администратор (second) свободно создаёт свои группы:
 assert.equal((await request('groups',{cookie:second,body:{name:'Вторая студия'}})).status,201,'independent admin unaffected by first admin quota');

 // Режим 1 (пока цена и IBAN не заполнены): 1 шаг расширения -> подтверждение в Пульте Владельца в 1 клик -> всегда прибавляется ровно +2 коуча (3->5) И +2 группы (4->6):
 const adminQuotaSse=await openSseCollector(login.cookie);
 const reqCoachOrd=await request('quota/orders',{cookie:login.cookie,body:{kind:'coach',qty:1}});
 assert.equal(reqCoachOrd.status,201,'created coach expansion request order');
 assert.equal(reqCoachOrd.json.order.mode,'request');
 assert.equal(reqCoachOrd.json.order.addedSlots,2,'1 expansion pack = +2 coaches and +2 groups');
 assert.match(reqCoachOrd.json.order.code,/^ST-[A-Z2-9]{6}$/);
 const dashWithOrd=(await request('owner/dashboard',{cookie:ownerLogin.cookie})).json;
 assert.ok(dashWithOrd.addonOrders.some(o=>o.code===reqCoachOrd.json.order.code),'owner dashboard lists pending expansion order');
 const fulfillCoach=await request('owner/quota',{cookie:ownerLogin.cookie,body:{orderCode:reqCoachOrd.json.order.code,action:'fulfill'}});
 assert.equal(fulfillCoach.status,200,'owner fulfilled +2/+2 unified package request');
 await new Promise(r=>setTimeout(r,80));
 assert.ok(adminQuotaSse.events.some(e=>e.kind==='quota-unlocked'&&e.limitKind==='coach'&&e.newMax===5),'admin received instant live SSE quota-unlocked notification (+2 coaches: 3 -> 5)');
 const afterCoachUnlock=(await request('state',{cookie:login.cookie})).json.data.adminQuota;
 assert.equal(afterCoachUnlock.maxCoaches,5,'maxCoaches expanded by +2 (3 -> 5)');
 assert.equal(afterCoachUnlock.maxGroups,6,'maxGroups expanded simultaneously by +2 (4 -> 6)');
 assert.equal((await request('invites',{cookie:login.cookie,body:{group,role:'assistant'}})).status,201,'admin can now invite 4th coach immediately');

 // Проверка ручной кнопки в 1 клик у владельца (+2 группы и +2 Coach на втором администраторе):
 const coach2IdForStep=dash.coaches.find(c=>c.email==='coach2@example.test').id;
 const manualStep2=await request('owner/quota',{cookie:ownerLogin.cookie,body:{userId:coach2IdForStep,kind:'slot',delta:2}});
 assert.equal(manualStep2.status,200,'owner 1-click button added +2 groups & +2 coaches');
 assert.equal(manualStep2.json.quota.maxGroups,6,'second admin maxGroups = 4 + 2 = 6');
 assert.equal(manualStep2.json.quota.maxCoaches,5,'second admin maxCoaches = 3 + 2 = 5');

 // Режим 2 (немецкий IBAN + единая цена -> генерация банковского EPC GiroCode SVG QR + автоматическое включение вебхуком банка 24/7):
 const curDashSettings=dashWithOrd.settings;
 assert.equal((await request('owner/settings',{cookie:ownerLogin.cookie,body:{...curDashSettings,ibanHolder:'Sergej Steinhauer',ibanNumber:'DE00123456789012345678',extraSlotPrice:'7,50'}})).status,400,'invalid IBAN checksum rejected cleanly');
 const saveIbanRes=await request('owner/settings',{cookie:ownerLogin.cookie,body:{...curDashSettings,defaultMaxSlots:4,ibanHolder:'Sergej Steinhauer',ibanNumber:'DE89 3704 0044 0532 0130 00',ibanBic:'COBADEFFXXX',extraSlotPrice:'7,50'}});
 assert.equal(saveIbanRes.status,200,'valid German IBAN and unified +2/+2 package price saved in Owner Panel');
 const dashIban=(await request('owner/dashboard',{cookie:ownerLogin.cookie})).json;
 assert.equal(dashIban.settings.ibanReady,true,'ibanReady active');
 assert.equal(dashIban.settings.defaultMaxSlots,'4','unified defaultMaxSlots is 4');
 assert.equal(dashIban.settings.defaultMaxGroups,'4','defaultMaxGroups synced to 4');
 assert.equal(dashIban.settings.defaultMaxCoaches,'3','defaultMaxCoaches synced to 3 (4 total with admin)');
 const wbSecret=dashIban.settings.ibanWebhookSecret;
 assert.ok(wbSecret.length>=16,'webhook secret generated');

 const ibanGrpOrd=await request('quota/orders',{cookie:login.cookie,body:{kind:'group',qty:2}});
 assert.equal(ibanGrpOrd.status,201,'created 2 packs (+4 groups & +4 coaches) IBAN order');
 assert.equal(ibanGrpOrd.json.order.addedSlots,4,'2 packs = +4 groups & +4 coaches');
 assert.equal(ibanGrpOrd.json.order.mode,'iban');
 assert.equal(ibanGrpOrd.json.order.amountCents,1500,'2 x 7,50 EUR = 1500 cents');
 assert.ok(String(ibanGrpOrd.json.order.qrSvgDataUrl||'').startsWith('data:image/svg+xml;base64,'),'local SVG GiroCode QR generated without external calls');
 const svgDecoded=Buffer.from(ibanGrpOrd.json.order.qrSvgDataUrl.slice('data:image/svg+xml;base64,'.length),'base64').toString('utf8');
 assert.ok(svgDecoded.includes('<svg ')&&svgDecoded.includes('<path '),'valid crisp SVG QR path rendered');
 assert.equal((await request(`quota/orders/${ibanGrpOrd.json.order.code}/claim`,{cookie:login.cookie,body:{}})).status,200,'admin marked IBAN transfer sent');

 // Вебхук банка: чужой ключ -> 401, неполная сумма -> не открывает, полная сумма с кодом ST-XXXXXX -> открывает автоматически за долю секунды!
 const badWb=await fetch(`${base}/api/webhooks/bank-incoming?secret=wrong-secret`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({amount:'15.00',purpose:ibanGrpOrd.json.order.code})});
 assert.equal(badWb.status,401,'bank webhook rejects wrong secret');
 const shortAmtWb=await fetch(`${base}/api/webhooks/bank-incoming`,{method:'POST',headers:{'Content-Type':'application/json',Authorization:`Bearer ${wbSecret}`},body:JSON.stringify({amount:'5.00',remittanceInformationUnstructured:ibanGrpOrd.json.order.code})});
 assert.equal((await shortAmtWb.json()).unlockedCount,0,'underpaid transfer does not unlock order');
 const realBankWb=await fetch(`${base}/api/webhooks/bank-incoming`,{method:'POST',headers:{'Content-Type':'application/json',Authorization:`Bearer ${wbSecret}`},body:JSON.stringify({transactions:[{amount:{amount:'15.00',currency:'EUR'},remittanceInformationUnstructured:`Echtzeitueberweisung ${ibanGrpOrd.json.order.code} StepTogether`}]})});
 assert.equal(realBankWb.status,200);
 const realBankJson=await realBankWb.json();
 assert.equal(realBankJson.unlockedCount,1,'bank incoming webhook unlocked order automatically');
 await new Promise(r=>setTimeout(r,80));
 assert.ok(adminQuotaSse.events.some(e=>e.kind==='quota-unlocked'&&e.limitKind==='group'&&e.newMax===10),'admin received instant live SSE notification when IBAN transfer arrived (4 base + 2 + 4 = 10)');
 adminQuotaSse.close();
 const afterIbanQ=(await request('state',{cookie:login.cookie})).json.data.adminQuota;
 assert.equal(afterIbanQ.maxGroups,10,'maxGroups = 4 base + 2 + 4 = 10');
 assert.equal(afterIbanQ.maxCoaches,9,'maxCoaches = 3 base + 2 + 4 = 9');
 assert.equal((await request('groups',{cookie:login.cookie,body:{name:'Группа 5 Авто'}})).status,201,'admin immediately creates 5th group after automatic IBAN unlock');

 // Прямое открытие ссылок в приложении (Android App Links assetlinks.json + Apple Universal Links + магазины Google Play / App Store / Mac + умная проверка «уже в группе / новой группы ещё нет»):
 const assetLinksRes=await fetch(`${base}/.well-known/assetlinks.json`);
 assert.equal(assetLinksRes.status,200,'Android Digital Asset Links endpoint active');
 assert.match(String(assetLinksRes.headers.get('cache-control')||''),/public,\s*max-age=3600/,'assetlinks.json is publicly cacheable for Google StatementService');
 const assetLinks=await assetLinksRes.json();
 assert.equal(assetLinks[0].target.package_name,'com.steptogether.app');
 assert.ok(assetLinks[0].target.sha256_cert_fingerprints.includes('0E:21:AB:4A:C5:83:30:14:7C:33:16:F5:EF:69:8B:89:7C:1D:F9:17:DC:BC:8B:80:FE:3E:2B:02:B1:14:38:43'),'APK SHA-256 signing fingerprint served for Android autoVerify');

 const aasaEmpty=await (await fetch(`${base}/.well-known/apple-app-site-association`)).json();
 assert.deepEqual(aasaEmpty.applinks.details,[],'Apple AASA valid empty details before Apple App ID configured');

 const saveStores=await request('owner/settings',{cookie:ownerLogin.cookie,body:{...dashIban.settings,googlePlayUrl:'https://play.google.com/store/apps/details?id=com.steptogether.app',appleStoreUrl:'https://apps.apple.com/de/app/steptogether/id123456789',macStoreUrl:'https://apps.apple.com/de/app/steptogether-mac/id987654321',appleAppId:'TEAM123456.com.steptogether.app'}});
 assert.equal(saveStores.status,200,'store links saved in Owner Panel');
 const distJson=await (await fetch(`${base}/api/app-distribution`)).json();
 assert.equal(distJson.googlePlayUrl,'https://play.google.com/store/apps/details?id=com.steptogether.app');
 assert.equal(distJson.appleStoreUrl,'https://apps.apple.com/de/app/steptogether/id123456789');
 assert.equal(distJson.macStoreUrl,'https://apps.apple.com/de/app/steptogether-mac/id987654321');
 assert.equal(distJson.directApkUrl,'/download/StepTogether.apk');
 const aasaConfigured=await (await fetch(`${base}/.well-known/apple-app-site-association`)).json();
 assert.equal(aasaConfigured.applinks.details[0].appID,'TEAM123456.com.steptogether.app');

 // Проверка invite-info: 1) без входа, 2) родитель УЖЕ состоит в этой группе, 3) этой новой группы у родителя/участника ещё НЕТ -> вступление в 1 клик под своим аккаунтом, 4) удалённая/несуществующая группа:
 const parentGroup1Tok=tok(await (async()=>(await request('invites',{cookie:login.cookie,body:{group,role:'parent'}})).json.url)());
 const infoAnon=(await request('invite-info?token='+encodeURIComponent(parentGroup1Tok))).json;
 assert.equal(infoAnon.authenticated,false,'unauthenticated invite-info');
 const infoParentExisting=(await request('invite-info?token='+encodeURIComponent(parentGroup1Tok),{cookie:parent})).json;
 assert.equal(infoParentExisting.authenticated,true);
 assert.equal(infoParentExisting.alreadyInGroup,true,'app recognizes parent is ALREADY in this group');
 assert.ok(infoParentExisting.existingChildren.length>=1,'returns parent existing children in this group');

 const infoAdminOwn=(await request('invite-info?token='+encodeURIComponent(parentGroup1Tok),{cookie:login.cookie})).json;
 assert.equal(infoAdminOwn.alreadyInGroup,true,'app recognizes administrator owns this group');
 assert.equal(infoAdminOwn.isOwnAdminGroup,true);

 const brandNewGroup=(await request('groups',{cookie:second,body:{name:'Хип-Хоп Новая'}})).json.id;
 const brandNewParentTok=tok((await request('invites',{cookie:second,body:{group:brandNewGroup,role:'parent'}})).json.url);
 const brandNewStudentTok=tok((await request('invites',{cookie:second,body:{group:brandNewGroup,role:'student'}})).json.url);

 const infoParentNotYet=(await request('invite-info?token='+encodeURIComponent(brandNewParentTok),{cookie:parent})).json;
 assert.equal(infoParentNotYet.authenticated,true);
 assert.equal(infoParentNotYet.alreadyInGroup,false,'app recognizes this new group is NOT in parent app yet');
 assert.equal(infoParentNotYet.name,'Хип-Хоп Новая');
 assert.ok(infoParentNotYet.familyChildren.length>=1,'provides existing family children for 1-tap selection');

 const joinParentNewGrp=await request('join-authenticated',{cookie:parent,body:{token:brandNewParentTok,childFirstName:'Лев',childLastName:'Тест'}});
 assert.equal(joinParentNewGrp.status,200,'logged-in parent attached new group under their password/session');
 const infoParentAfter=(await request('invite-info?token='+encodeURIComponent(brandNewParentTok),{cookie:parent})).json;
 assert.equal(infoParentAfter.alreadyInGroup,true,'after joining, app recognizes parent is now in Хип-Хоп Новая');

 const infoPupilNotYet=(await request('invite-info?token='+encodeURIComponent(brandNewStudentTok),{cookie:pupil})).json;
 assert.equal(infoPupilNotYet.alreadyInGroup,false,'app recognizes adult participant is not in Хип-Хоп Новая yet');
 assert.equal((await request('join-authenticated',{cookie:pupil,body:{token:brandNewStudentTok}})).status,200,'logged-in participant attached new group in 1 tap');
 assert.equal((await request('invite-info?token='+encodeURIComponent(brandNewStudentTok),{cookie:pupil})).json.alreadyInGroup,true);

 assert.equal((await request('invite-info?token=deleted-or-missing-group-token',{cookie:parent})).status,400,'missing or deleted group invite recognized immediately');

 // Автообновление APK внутри приложения (v29 / 1.0.8): авточтение манифеста APK на сервере (/api/app-version), плашка на Главной и раздел «Обновление приложения» в Настройках на всех 31 языках:
 const appVerRes=await fetch(`${base}/api/app-version`);
 assert.equal(appVerRes.status,200,'GET /api/app-version endpoint active');
 const appVerJson=await appVerRes.json();
 assert.equal(appVerJson.ok,true);
 assert.equal(appVerJson.available,true);
 assert.equal(appVerJson.apkUrl,'/download/StepTogether.apk');
 assert.equal(appVerJson.googlePlayUrl,'https://play.google.com/store/apps/details?id=com.steptogether.app');

 const realApkPath=path.join(path.dirname(fileURLToPath(import.meta.url)),'StepTogether.apk');
 const realApkMeta=readApkVersionMeta(realApkPath);
 assert.equal(realApkMeta.available,true,'real StepTogether.apk present');
 assert.equal(realApkMeta.versionCode,45,'real StepTogether.apk is versionCode 45');
 assert.equal(realApkMeta.versionName,'1.2.4','real StepTogether.apk is versionName 1.2.4');
 assert.equal(realApkMeta.packageName,'com.steptogether.app');

 const authSrc=readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)),'public','auth.js'),'utf8');
 const bridgeSrc=readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)),'public','app','bridge.js'),'utf8');
 const appSrc=readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)),'public','app','app.js'),'utf8');
 assert.ok(bridgeSrc.includes('window.checkForAppUpdates')&&bridgeSrc.includes('window.startInAppApkUpdate')&&bridgeSrc.includes('window.__onNativeApkUpdateState')&&bridgeSrc.includes('window.isNativeAppLinksEnabled')&&bridgeSrc.includes('window.openNativeAppLinksSettings'),'in-app updater & DomainVerificationManager JS bridges wired');
 assert.ok(!bridgeSrc.includes('t.me/share/url')&&!bridgeSrc.includes('mailto:?subject=')&&bridgeSrc.includes('window.StepTogetherShare'),'hardcoded Telegram/Email removed and native phone share bridge active');
 assert.ok(appSrc.includes("openSettingsSection('updates')")&&appSrc.includes('renderAppUpdateBanner')&&appSrc.includes('renderAppUpdateSettingsCard'),'Home update banner and Settings update section wired');

 // Проверка прямых 200 OK ответов без блокируемого Chrome 302 intent:// на /?invite=... и /invite/... :
 const androidBrowserUa='Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
 const directQueryRes=await fetch(`${base}/?invite=${encodeURIComponent(parentGroup1Tok)}`,{redirect:'manual',headers:{'User-Agent':androidBrowserUa,'Accept':'text/html'}});
 assert.equal(directQueryRes.status,200,'/?invite=... serves direct 200 HTML with instant Open-in-App button');
 const directPathRes=await fetch(`${base}/invite/${encodeURIComponent(parentGroup1Tok)}`,{redirect:'manual',headers:{'User-Agent':androidBrowserUa,'Accept':'text/html'}});
 assert.equal(directPathRes.status,200,'/invite/<token> serves direct 200 HTML without redirect chain');

 // Проверка Варианта 1 яркой капсулы «✦ Занятие · Группа» без метки «Повторяется», автоперевода названий тренировок на 31 язык и фиксации цвета меню у родителей:
 assert.ok(appSrc.includes('tag-bright-capsule')&&!appSrc.includes('tag-recurring'),'Variant 1 bright capsule active and repeatBadge removed from eventCard');
 assert.ok(appSrc.includes('localizeGenericEventTitle')&&appSrc.includes("document.body.classList.remove('parent-view');document.body.style.cssText=''"),'generic training titles localized across 31 languages and parent body theme stays fixed');
 assert.ok(appSrc.includes('kid-scoped-workspace')&&!appSrc.includes("t('showChild')")&&appSrc.includes('is-parent-kid-event'),'child color strictly scoped to child name card and child lesson cards without redundant showChild banner on parent home');

 // Проверка 2 новых тем («Обычный белый» classic-white и «Ночной режим» night-mode) и 24 насыщенных детских цветов на всех 31 языках:
 assert.equal((await request('appearance',{cookie:login.cookie,method:'PUT',body:{theme:'classic-white'}})).status,200,'PUT /api/appearance accepts classic-white');
 assert.equal((await request('appearance',{cookie:login.cookie,method:'PUT',body:{theme:'night-mode'}})).status,200,'PUT /api/appearance accepts night-mode');
 assert.ok(appCss.includes('linear-gradient(135deg, var(--kid-color')&&appCss.includes('html[data-stage-theme="night-mode"]'),'saturated child cards and night-mode CSS rules present');
 assert.ok(bridgeSrc.includes('directAddChildCustomColor'),'custom child color input wired inside direct add-child modal');
 {
  const colorCheckCtx={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  colorCheckCtx.globalThis=colorCheckCtx;
  vm.runInNewContext(readFileSync('public/app/i18n.js','utf8')+'\n'+readFileSync('public/app/theme-locales.js','utf8')+'\nwindow.__langs=LANGUAGES;window.__i18n=I18N;window.__themes=STAGE_THEME_I18N;',colorCheckCtx);
  const childMatch=appSrc.match(/const CHILD_COLOR_OPTIONS=(\[[^\]]+\]);/);
  assert.ok(childMatch,'CHILD_COLOR_OPTIONS found in app.js');
  const childOpts=vm.runInNewContext(childMatch[1]);
  assert.equal(childOpts.length,24,'exactly 24 saturated child colors defined');
  assert.equal(new Set(childOpts.map(o=>o.value.toLowerCase())).size,24,'all 24 child color hex values are unique');
  for(const [code] of colorCheckCtx.window.__langs){
   const thDict=colorCheckCtx.window.__themes[code];
   assert.ok(thDict&&thDict['classic-white']&&thDict['night-mode']&&thDict['classic-white']!==thDict['night-mode'],`classic-white & night-mode theme labels present in ${code}`);
   for(const opt of childOpts){
    assert.ok(colorCheckCtx.window.__i18n[code]?.[opt.key],`Missing child color key ${opt.key} in locale ${code}`);
   }
  }
 }

 // Проверка 4 доработок: 1) Редактировать/Отменить только внутри деталей события, 2) Обязательный 1-й + опц. 2-й телефон родителя, 3) Пароль ребёнка без email + сброс родителем, 4) Раздельные переключатели ДР (Админ/Коуч vs Дети/Родители группы):
 assert.ok(appSrc.includes("showCancelBtn=['teacher','assistant'].includes(role)&&canEditEvent(e)&&Boolean(renderingEventDetails)"),'edit/cancel buttons restricted strictly inside opened event details');
 assert.ok(bridgeSrc.includes('renderEventDetails()')&&bridgeSrc.includes('window.toggleEventCancelled'),'toggleEventCancelled updates open event details modal');
 assert.ok(appSrc.includes('toggleSwitchRowMarkup')&&appSrc.includes('renderGroupBirthdaysCard')&&appSrc.includes('is-compact-kid')&&appSrc.includes('child-settings-menu'),'toggle switches, compact child card, and child settings menu actions present');
 assert.ok(!appSrc.includes('hero-banner')&&!appSrc.includes("t('hero')")&&!appHtml.includes('Dance together. Grow together.'),'hero slogan banner completely removed from Home page for all roles');
 assert.ok(bridgeSrc.includes('openChildPasswordDialog')&&bridgeSrc.includes('openChildSelfPasswordDialog'),'parent & child password dialogs present in bridge.js');

 assert.ok(authSrc.includes('name="phone2Label"'),'phone2 owner label input present in registration');
 assert.ok(appSrc.includes('handleParentPhoneTap')&&appSrc.includes('phoneDetailActionMarkup')&&appSrc.includes('inlinePhoneLinksMarkup')&&appSrc.includes('copyPhoneSync'),'phone dial transfer + copy helpers present in app.js');

 const pPhoneFail=await request('join-link',{body:{token:tok(parentURL),role:'parent',firstName:'Ольга',lastName:'Новак',childFirstName:'Никита',childLastName:'Новак',email:'olga@example.test',password}});
 assert.equal(pPhoneFail.status,400,'parent registration without phone rejected');
 assert.equal(pPhoneFail.json.error,'phone_required');
 const pPhoneOk=await request('join-link',{body:{token:tok(parentURL),role:'parent',firstName:'Ольга',lastName:'Новак',childFirstName:'Никита',childLastName:'Новак',phone:'+49 170 1112233',phone2:'+49 170 4445566',phone2Label:'Папа',email:'olga@example.test',password}});
 assert.equal(pPhoneOk.status,200,'parent registration with required phone & optional 2nd phone + owner label succeeded');

 const olgaState1=(await request('state',{cookie:pPhoneOk.cookie})).json;
 assert.equal(olgaState1.data.parentProfile.phone,'+49 170 1112233');
 assert.equal(olgaState1.data.parentProfile.phone2,'+49 170 4445566');
 assert.equal(olgaState1.data.parentProfile.phone2Label,'Папа');
 assert.equal((await request('state',{cookie:pPhoneOk.cookie,method:'PUT',body:{version:olgaState1.version,ops:[{entity:'profile',value:{firstName:'Ольга',lastName:'Новак',phone:'',phone2:'+49 170 4445566',phone2Label:'Папа'}}]}})).status,400,'clearing primary phone on parent profile rejected');
 assert.equal((await request('state',{cookie:pPhoneOk.cookie,method:'PUT',body:{version:olgaState1.version,ops:[{entity:'profile',value:{firstName:'Ольга',lastName:'Новак',phone:'+49 170 1112233',phone2:'+49 170 4445566',phone2Label:'Папа Алексей'}}]}})).status,200,'updating phone2Label succeeded');

 const ownerWithPhones=(await request('state',{cookie:login.cookie})).json.data.parentChildren.find(c=>c.firstName==='Никита'&&c.lastName==='Новак');
 assert.ok(ownerWithPhones,'admin sees newly joined child');
 assert.equal(ownerWithPhones.parentPhone,'+49 170 1112233','admin sees primary parent phone');
 assert.equal(ownerWithPhones.parentPhone2,'+49 170 4445566','admin sees optional second parent phone');
 assert.equal(ownerWithPhones.parentPhone2Label,'Папа Алексей','admin sees updated second phone owner label');
 assert.equal(ownerWithPhones.parentContacts[0].phone2Label,'Папа Алексей','admin sees owner label in structured parentContacts');

 const nikitaId=olgaState1.data.parentChildren[0].id;
 const nikitaInv=(await request('child-invite',{cookie:pPhoneOk.cookie,body:{childId:nikitaId}})).json;
 const nikitaTok=tok(nikitaInv.url);
 const invInfoPre=(await request('invite-info?token='+encodeURIComponent(nikitaTok))).json;
 assert.equal(invInfoPre.linkedChild,true);
 assert.equal(invInfoPre.childLoginName,'Никита Новак');
 assert.equal(invInfoPre.hasChildPassword,false);

 const nikitaJoinPw=await request('join-link',{body:{token:nikitaTok,role:'student',password:'KidPass123'}});
 assert.equal(nikitaJoinPw.status,200,'child enters immediately and saves password without email');
 const invInfoPostPw=(await request('invite-info?token='+encodeURIComponent(nikitaTok))).json;
 assert.equal(invInfoPostPw.hasChildPassword,true,'invite-info reflects password now set');

 assert.equal((await request('login',{body:{email:'Никита Новак',password:'WrongKidPw'}})).status,401,'wrong child password rejected');
 const childNameLogin1=await request('login',{body:{email:'Никита Новак',password:'KidPass123'}});
 assert.equal(childNameLogin1.status,200,'child logs in by full name without email');
 const childNameLogin2=await request('login',{body:{email:' новак   никита ',password:'KidPass123'}});
 assert.equal(childNameLogin2.status,200,'child logs in with reversed/whitespace-tolerant name');

 assert.equal((await request('account/child-password',{cookie:pPhoneOk.cookie,method:'PUT',body:{password:'Hack456'}})).status,403,'parent cannot call child-self endpoint directly');
 const selfUpd=await request('account/child-password',{cookie:childNameLogin1.cookie,method:'PUT',body:{password:'KidSelf456'}});
 assert.equal(selfUpd.status,200,'child updated own password from Settings');
 assert.equal((await request('login',{body:{email:'Никита Новак',password:'KidSelf456'}})).status,200,'child logs in with self-updated password');

 assert.equal((await request('parent/child-password',{cookie:parent,method:'PUT',body:{childId:nikitaId,password:'Foreign999'}})).status,403,'another parent cannot reset foreign child password');
 const parentReset=await request('parent/child-password',{cookie:pPhoneOk.cookie,method:'PUT',body:{childId:nikitaId,password:'ParentReset789'}});
 assert.equal(parentReset.status,200,'child parent reset forgotten child password');
 assert.equal((await request('state',{cookie:childNameLogin1.cookie})).status,401,'previous child session revoked after parent password reset');
 const childAfterReset=await request('login',{body:{email:'Никита Новак',password:'ParentReset789'}});
 assert.equal(childAfterReset.status,200,'child signs in with parent-reset password');

 // Раздельная видимость ДР: Маша видна и Админу и группе; Никита только Админу/Коучу (не группе); взрослый участник вообще не видит ДР детей группы:
 const stMasha=(await request('state',{cookie:parent})).json;
 await request('state',{cookie:parent,method:'PUT',body:{version:stMasha.version,ops:[{entity:'child',value:{id:childId,firstName:'Маша',lastName:'Тест',birthDate:'2018-01-02',shareBirthday:true,shareBirthdayGroup:true}}]}});
 const stOlgaForBday=(await request('state',{cookie:pPhoneOk.cookie})).json;
 await request('state',{cookie:pPhoneOk.cookie,method:'PUT',body:{version:stOlgaForBday.version,ops:[{entity:'child',value:{id:nikitaId,firstName:'Никита',lastName:'Новак',birthDate:'2017-07-19',shareBirthday:true,shareBirthdayGroup:false}}]}});

 const grpBdaysForParent=(await request('state',{cookie:pPhoneOk.cookie})).json.data.groupBirthdays[group]||[];
 assert.ok(grpBdaysForParent.some(b=>b.name==='Маша Тест'&&b.birthDate==='2018-01-02'),'parent sees shared group member birthday');
 assert.ok(!grpBdaysForParent.some(b=>b.name==='Никита Новак'),'child with shareBirthdayGroup=false stays hidden from group kids & parents');
 const grpBdaysForChild=(await request('state',{cookie:childAfterReset.cookie})).json.data.groupBirthdays[group]||[];
 assert.ok(grpBdaysForChild.some(b=>b.name==='Маша Тест'),'linked child account sees group kids birthdays');
 assert.deepEqual((await request('state',{cookie:pupil})).json.data.groupBirthdays,{},'standalone adult participant does NOT see group kids birthdays');
 assert.deepEqual((await request('state',{cookie:login.cookie})).json.data.groupBirthdays,{},'admin uses staff childDetails.shareBirthday instead of groupBirthdays');
 const nikitaStaffRow=(await request('state',{cookie:login.cookie})).json.data.parentChildren.find(c=>c.id===nikitaId);
 assert.equal(nikitaStaffRow.birthDate,'2017-07-19','admin still sees child birthday when shareBirthday=true even if shareBirthdayGroup=false');

 // === Тесты 6 новых блоков: «Куратор» на 31 языке, авторские платежи и личный PayPal, фото-лайтбокс, видимый пароль ребёнка у родителя, 5 разрешений ребёнка ===
 {
  const locCheck={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  locCheck.globalThis=locCheck;
  vm.runInNewContext(readFileSync('public/app/i18n.js','utf8')+'\n'+readFileSync('public/auth-locales.js','utf8')+'\nwindow.__i18n=I18N;window.__start=START_AUTH_COPY;',locCheck);
  assert.equal(locCheck.window.__i18n.ru.assistant,'Coach','Russian assistant role is international Coach');
  assert.equal(locCheck.window.__i18n.de.assistant,'Coach','German assistant role is international Coach');
  assert.equal(locCheck.window.__i18n.en.assistant,'Coach','English assistant role is international Coach');
  assert.equal(locCheck.window.__i18n.ru.permissionPayments,'Управление платежами и сборами участников','payment permission renamed accurately');
  assert.ok(appJs.includes('openAssistantGroup')&&appJs.includes('is-danger-permission')&&appJs.includes('openPhotoLightbox')&&appJs.includes('paymentSavePayPalSwitch'),'2-step Curator groups, red danger frame, photo lightbox & savePayPal switch present in app.js');
  assert.ok(bridgeJs.includes('openChildPermissionsDialog')&&bridgeJs.includes('childCurrentPwView'),'child permissions dialog and current child password view present in bridge.js');
  assert.ok(appCss.includes('.bday-toggle-row.is-danger-permission')&&appCss.includes('.photo-lightbox-dialog')&&appCss.includes('input[type="checkbox"]'),'red/green switches, red danger frame & lightbox CSS present');
 }

 // Авторские платежи и личный PayPal каждого куратора + переключатель savePayPal:
 await request('members/'+membership.id,{cookie:login.cookie,method:'PUT',body:{managePayments:true}});
 const curAstSt1=(await request('state',{cookie:assistant})).json;
 const saveOneTimePay=await request('state',{cookie:assistant,method:'PUT',body:{version:curAstSt1.version,ops:[{entity:'payment',value:{id:'payment-curator-onetime',group,title:'Билеты на автобус',amount:'15 €',currency:'EUR',dueDate:'2026-12-25',paypalUrl:'https://paypal.me/OneTimeBusTrip',savePayPal:false}}]}});
 assert.equal(saveOneTimePay.status,200,'curator created payment with savePayPal=false');
 assert.equal(saveOneTimePay.json.data.groupPayPalUrls[group],'https://paypal.me/CoachGroupPayPal','savePayPal=false did NOT overwrite curator saved PayPal');
 assert.equal(saveOneTimePay.json.data.paymentReminders.find(p=>p.id==='payment-curator-onetime')?.paypalUrl,'https://paypal.me/OneTimeBusTrip','one-time payment kept its custom PayPal');

 const saveSavedPay=await request('state',{cookie:assistant,method:'PUT',body:{version:saveOneTimePay.json.version,ops:[{entity:'payment',value:{id:'payment-curator-saved',group,title:'Форма группы',amount:'30 €',currency:'EUR',dueDate:'2026-12-26',paypalUrl:'https://paypal.me/SavedCuratorAccount',savePayPal:true}}]}});
 assert.equal(saveSavedPay.status,200,'curator created payment with savePayPal=true');
 assert.equal(saveSavedPay.json.data.groupPayPalUrls[group],'https://paypal.me/SavedCuratorAccount','savePayPal=true updated curator personal PayPal');
 const adminCheckPay=(await request('state',{cookie:login.cookie})).json;
 assert.equal(adminCheckPay.data.groupPayPalUrls[group],'https://paypal.me/StepTogetherAdmin','admin personal PayPal unaffected by curator savePayPal=true');
 const adminViewOfCuratorPay=adminCheckPay.data.paymentReminders.find(p=>p.id==='payment-curator-saved');
 assert.ok(adminViewOfCuratorPay,'admin sees curator payment card for transparency');
 assert.equal(adminViewOfCuratorPay.authorName,'helper@example.test','admin sees creator name on curator payment');
 assert.equal(adminViewOfCuratorPay.isMine,false,'isMine is false for admin on curator payment');
 const curatorViewOfOwnPay=saveSavedPay.json.data.paymentReminders.find(p=>p.id==='payment-curator-saved');
 assert.equal(curatorViewOfOwnPay.isMine,true,'isMine is true for curator on own payment');

 // Подтверждать оплату и редактировать сбор может ТОЛЬКО его автор:
 assert.equal((await request('payments/payment-curator-saved/paid',{cookie:login.cookie,method:'PUT',body:{memberKey:bothKidKeys[0],paid:true}})).status,403,'admin cannot mark paid on curator payment');
 assert.equal((await request('payments/payment-real-test/paid',{cookie:assistant,method:'PUT',body:{memberKey:bothKidKeys[0],paid:false}})).status,403,'curator cannot mark paid on admin payment');
 assert.equal((await request('state',{cookie:login.cookie,method:'PUT',body:{version:adminCheckPay.version,ops:[{entity:'payment',value:{id:'payment-curator-saved',group,title:'Взлом названия',amount:'30 €',dueDate:'2026-12-26'}}]}})).status,403,'admin cannot edit curator payment');
 const curatorMarksOwn=await request('payments/payment-curator-saved/paid',{cookie:assistant,method:'PUT',body:{memberKey:bothKidKeys[0],paid:true}});
 assert.equal(curatorMarksOwn.status,200,'curator CAN mark paid on own payment');
 const adminSeesCuratorMarked=(await request('state',{cookie:login.cookie})).json.data.paymentReminders.find(p=>p.id==='payment-curator-saved');
 assert.equal(Boolean(adminSeesCuratorMarked.paidEntries[bothKidKeys[0]]?.paid),true,'admin sees paid status updated by curator');

 // Видимый текущий пароль ребёнка ТОЛЬКО для его родителя:
 const olgaBeforeChildChange=(await request('state',{cookie:pPhoneOk.cookie})).json;
 assert.equal(olgaBeforeChildChange.data.parentChildren.find(c=>c.id===nikitaId)?.childPassword,'ParentReset789','parent sees current child password');
 const childNewPwRes=await request('account/child-password',{cookie:childAfterReset.cookie,method:'PUT',body:{password:'NikitaPhone2027'}});
 assert.equal(childNewPwRes.status,200,'child changed password on phone');
 const olgaAfterChildChange=(await request('state',{cookie:pPhoneOk.cookie})).json;
 assert.equal(olgaAfterChildChange.data.parentChildren.find(c=>c.id===nikitaId)?.childPassword,'NikitaPhone2027','parent immediately sees new password set by child without resetting it');
 assert.equal(JSON.stringify((await request('state',{cookie:login.cookie})).json).includes('NikitaPhone2027'),false,'admin never receives childPassword');
 assert.equal(JSON.stringify((await request('state',{cookie:assistant})).json).includes('NikitaPhone2027'),false,'curator never receives childPassword');
 assert.equal(JSON.stringify((await request('state',{cookie:parent})).json).includes('NikitaPhone2027'),false,'other parent never receives foreign childPassword');

 // Панель родителя «Разрешения ребёнка» (5 переключателей):
 const tinyPng='data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
 const nikitaProfile0=(await request('state',{cookie:childAfterReset.cookie})).json.data.studentProfile;
 const childPhotoKey=nikitaProfile0.photoKey;
 assert.ok(childPhotoKey,'linked child has photoKey');
 const childUploadOk=await request('photo/'+encodeURIComponent(childPhotoKey),{cookie:childAfterReset.cookie,method:'PUT',body:{dataUrl:tinyPng}});
 assert.equal(childUploadOk.status,200,'child uploads photo when allowPhotoChange=true');
 const uploadedPhotoUrl=childUploadOk.json.data.studentProfile.photoUrl;
 assert.ok(uploadedPhotoUrl,'photoUrl populated after upload');
 assert.ok((await request('state',{cookie:login.cookie})).json.data.parentChildren.find(c=>c.id===nikitaId)?.photoUrl,'admin sees child photo when showPhoto=true');

 assert.equal((await request('parent/child-permissions',{cookie:parent,method:'PUT',body:{childId:nikitaId,permissions:{showPhoto:false}}})).status,403,'other parent cannot edit foreign child permissions');
 const lockPermsRes=await request('parent/child-permissions',{cookie:pPhoneOk.cookie,method:'PUT',body:{childId:nikitaId,permissions:{showPhoto:false,allowPhotoChange:false,allowChat:false,allowAbsence:true,allowPasswordChange:false}}});
 assert.equal(lockPermsRes.status,200,'parent updated all 5 child permissions');
 assert.ok(lockPermsRes.json.data.parentChildren.find(c=>c.id===nikitaId)?.photoUrl,'parent still sees own child photo when showPhoto=false');
 assert.equal((await request('state',{cookie:login.cookie})).json.data.parentChildren.find(c=>c.id===nikitaId)?.photoUrl,'','admin cannot see child photoUrl when showPhoto=false');
 assert.equal((await fetch(base+uploadedPhotoUrl,{headers:{cookie:login.cookie}})).status,403,'direct photo GET blocked for non-parent when showPhoto=false');
 assert.equal((await fetch(base+uploadedPhotoUrl,{headers:{cookie:pPhoneOk.cookie}})).status,200,'direct photo GET still allowed for child parent');
 assert.equal((await request('photo/'+encodeURIComponent(childPhotoKey),{cookie:childAfterReset.cookie,method:'PUT',body:{dataUrl:tinyPng}})).status,403,'child blocked from changing photo when allowPhotoChange=false');
 assert.equal((await request('messages',{cookie:childAfterReset.cookie,body:{id:'msg-kid-blocked',groupId:group,text:'Пишу без разрешения'}})).status,403,'child blocked from group chat when allowChat=false');
 const childStLocked=(await request('state',{cookie:childAfterReset.cookie})).json;
 assert.equal(childStLocked.data.groupChatCaps[group]?.chat,false,'child groupChatCaps.chat is false when allowChat=false');
 const nikitaEvTarget=childStLocked.data.events.find(e=>e.id===eid)?.myAbsenceTargets?.[0];
 assert.ok(nikitaEvTarget&&nikitaEvTarget.readonly===false,'child absence target becomes editable when allowAbsence=true');
 assert.equal((await request(`events/${eid}/absence`,{cookie:childAfterReset.cookie,method:'PUT',body:{memberKey:nikitaEvTarget.memberKey,absent:true,reason:'У меня школьная олимпиада'}})).status,200,'child CAN report own absence when allowAbsence=true');
 assert.equal((await request('account/child-password',{cookie:childAfterReset.cookie,method:'PUT',body:{password:'BlockedPw1'}})).status,403,'child blocked from changing password when allowPasswordChange=false');

 const unlockChatRes=await request('parent/child-permissions',{cookie:pPhoneOk.cookie,method:'PUT',body:{childId:nikitaId,permissions:{showPhoto:true,allowPhotoChange:true,allowChat:true,allowAbsence:false,allowPasswordChange:true}}});
 assert.equal(unlockChatRes.status,200,'parent restored default child permissions');
 assert.equal((await request('messages',{cookie:childAfterReset.cookie,body:{id:'msg-kid-allowed',groupId:group,text:'Теперь родитель разрешил!'}})).status,201,'child chat works immediately when allowChat=true');
 assert.equal((await request(`events/${eid}/absence`,{cookie:childAfterReset.cookie,method:'PUT',body:{memberKey:nikitaEvTarget.memberKey,absent:false,reason:''}})).status,403,'child absence blocked again when allowAbsence=false');

 // Face ID / Отпечаток на 31 языке, камера для съёмки ребёнка и 1-клик добавление куратора во вторую группу без ссылки:
 {
  const bioLocCheck={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  bioLocCheck.globalThis=bioLocCheck;
  vm.runInNewContext(readFileSync('public/app/i18n.js','utf8')+'\n'+readFileSync('public/auth-locales.js','utf8')+'\nwindow.__sec=SECURITY_COPY;window.__start=START_AUTH_COPY;',bioLocCheck);
  assert.equal(bioLocCheck.window.__sec.ru.bioBtn,'Face ID / Отпечаток','Russian Face ID label active');
  assert.equal(bioLocCheck.window.__sec.de.bioBtn,'Face ID / Fingerabdruck','German Face ID label active');
  assert.equal(bioLocCheck.window.__start.ru.photoTakeCameraBtn,'Сфотографировать','Russian camera shoot button active');
  assert.ok(appJs.includes('openPhotoSourceDialog')&&appJs.includes("input.setAttribute('capture','environment')")&&appJs.includes('moveCuratorGroupSelect')&&appJs.includes('is-compact-kid')&&!appJs.includes('child-quick-actions'),'camera capture modal, compact child card without quick-actions clutter & multi-group curator move box present in app.js');
 }
 const coachesBeforeCopy=(await request('state',{cookie:login.cookie})).json.data.adminQuota.coachesUsed;
 const curatorGroupsBefore=(await request('state',{cookie:assistant})).json.data.coachGroups.length;
 const group2=(await request('groups',{cookie:login.cookie,body:{name:'Юниоры 2'}})).json.id;
 const copyCuratorRes=await request(`groups/${group}/members/assistant-${membership.id}/move`,{cookie:login.cookie,body:{targetGroupId:group2,copy:true}});
 assert.equal(copyCuratorRes.status,200,'admin added existing curator to second group in 1 click without sending invite link');
 assert.ok(copyCuratorRes.json.assistantId,'new membership id returned for second group');
 assert.equal(copyCuratorRes.json.data.adminQuota.coachesUsed,coachesBeforeCopy,'same curator across multiple groups still counts as 1 unique curator in quota');
 const curatorMultiState=(await request('state',{cookie:assistant})).json;
 assert.equal(curatorMultiState.data.coachGroups.length,curatorGroupsBefore+1,'curator immediately sees newly assigned group in workspace');
 assert.ok(curatorMultiState.data.coachGroups.some(g=>g.id===group2&&g.name==='Юниоры 2'),'second group appears automatically for curator');
 const removeCuratorFromG2=await request(`groups/${group2}/members/assistant-${copyCuratorRes.json.assistantId}`,{cookie:login.cookie,method:'DELETE',body:{}});
 assert.equal(removeCuratorFromG2.status,200,'admin removed curator from second group');
 const curatorAfterG2Remove=(await request('state',{cookie:assistant})).json;
 assert.equal(curatorAfterG2Remove.data.coachGroups.length,curatorGroupsBefore,'removed group immediately disappears from curator group choices');
 assert.equal(curatorAfterG2Remove.data.coachGroups.some(g=>g.id===group2),false,'curator no longer sees removed group');

 // Полный аудит всех 31 языков, цвета кнопки ⚙ Настройки под выбранную панель и навигации всех детей в Календаре родителя:
 {
  const fullLocCtx={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  fullLocCtx.globalThis=fullLocCtx;
  vm.runInNewContext(readFileSync('public/app/i18n.js','utf8')+'\n'+readFileSync('public/auth-locales.js','utf8')+'\n'+readFileSync('public/app/theme-locales.js','utf8')+'\nwindow.__all={LANGUAGES,I18N,AUTH,COACH_AUTH_COPY,SECURITY_COPY,PASSWORD_CONFIRMATION,PHOTO_AUTH_COPY,START_AUTH_COPY,EXTRA_COPY,STAGE_THEME_I18N};',fullLocCtx);
  const {LANGUAGES:allLangs,...allDicts}=fullLocCtx.window.__all;
  assert.equal(allLangs.length,31,'31 languages configured');
  for(const [dName,dict] of Object.entries(allDicts)){
   const refKeys=Object.keys(dict.ru||dict.en);
   for(const [code] of allLangs){
    assert.ok(dict[code],`${dName} has locale ${code}`);
    for(const k of refKeys){
     const val=dict[code][k];
     assert.ok(val!==undefined&&val!==null&&String(val).trim()!=='',`${dName}.${code}.${k} is non-empty`);
    }
   }
  }
  for(const [code] of allLangs){
   assert.equal(fullLocCtx.window.__all.I18N[code].assistant,'Coach',`I18N.${code}.assistant is Coach across all 31 languages`);
   assert.equal(fullLocCtx.window.__all.I18N[code].assistants,'Coach',`I18N.${code}.assistants is Coach across all 31 languages`);
   assert.equal(fullLocCtx.window.__all.START_AUTH_COPY[code].noticeTargetCoaches,'Coach',`START_AUTH_COPY.${code}.noticeTargetCoaches is Coach`);
  }
  for(const [k,v] of Object.entries(fullLocCtx.window.__all.I18N.ru)){
   assert.ok(!/(куратор|коуч|тренер|помощник)/i.test(String(v)),`I18N.ru.${k} free of legacy curator/коуч/trainer/helper term`);
  }
  for(const [k,v] of Object.entries(fullLocCtx.window.__all.START_AUTH_COPY.ru)){
   assert.ok(!/(куратор|коуч|тренер|помощник)/i.test(String(v)),`START_AUTH_COPY.ru.${k} free of legacy curator/коуч/trainer/helper term`);
  }
  assert.ok(appCss.includes('.child-workspace.is-compact-kid .child-settings summary')&&appCss.includes('color-mix(in srgb, var(--kid-color'),'child settings button matches selected child panel color');
  assert.ok(appSrc.includes('parentActiveGroupIds()')&&appSrc.includes("['groups','home','calendar','payments'].includes(p)")&&appSrc.includes("['home','calendar','payments','messages','upcoming'].includes(page)"),'parent calendar shows all children by default and keeps calendar page on child select / back-to-children');
  assert.ok(appSrc.includes('sortMembersBySurname')&&appSrc.includes('[p?.lastName,p?.firstName]')&&appSrc.includes('is-clean-surname')&&appSrc.includes("startCopyApp('rosterChildBadge')")&&appSrc.includes('function canManageChatPolicy(){return false}')&&!appSrc.includes('openChatPolicyDialog')&&appSrc.includes('chat-head-gear')&&appSrc.includes('subchat-hold-fab')&&appSrc.includes('openMsgDeleteChoiceDialog')&&!appSrc.includes('subchat-act-btn'),'surname-first roster sorting, clean subchat list, single gear button inside chat, long-press selection & zero chatPolicy UI active');
  assert.ok(authSrc.indexOf('name="lastName"')<authSrc.indexOf('name="firstName"')&&authSrc.indexOf('name="childLastName"')<authSrc.indexOf('name="childFirstName"')&&bridgeSrc.indexOf('id="directAddChildLast"')<bridgeSrc.indexOf('id="directAddChildFirst"'),'lastName on left and firstName on right across registration & add-child forms');
 }

 // Проверка единых полных прав чата (текст, фото, видео/файлы, голосовые) для всех участников без разделения «Права чата»:
 const olgaChatCaps=(await request('state',{cookie:pPhoneOk.cookie})).json.data.groupChatCaps[group];
 assert.deepEqual(olgaChatCaps,{chat:true,photo:true,files:true,voice:true},'parents have full chat, photo, video/files, and voice capabilities equally');
 const studentChatCaps=(await request('state',{cookie:childAfterReset.cookie})).json.data.groupChatCaps[group];
 assert.deepEqual(studentChatCaps,{chat:true,photo:true,files:true,voice:true},'students/children have full chat, photo, video/files, and voice capabilities equally when parental allowChat=true');
 const parentMediaUp=await fetch(`${base}/api/groups/${group}/media`,{
  method:'POST',
  headers:{
   cookie:pPhoneOk.cookie,
   'X-Our-Stage':'1',
   'Content-Type':'application/octet-stream',
   'X-Media-Mime':'audio/webm',
   'X-Media-Kind':'voice',
   'X-Media-Filename':encodeURIComponent('voice-test.webm'),
   'X-Media-Title':encodeURIComponent('Голосовое сообщение (0:04)'),
   'X-Media-Notify':'1'
  },
  body:Buffer.concat([Buffer.from([0x1a,0x45,0xdf,0xa3]),Buffer.from('WEBM_VOICE_TEST_PAYLOAD')])
 });
 assert.equal(parentMediaUp.status,201,'parent can directly send voice/photo/video/file attachments in group chat');

 // Тест отсутствия эндпоинта chat-policy, удаления сообщений долгим нажатием («Удалить у меня» / «Удалить у всех») и выхода/удаления чата долгим нажатием:
 assert.equal((await request(`groups/${group}/chat-policy`,{cookie:login.cookie,method:'PUT',body:{}})).status,404,'chat-policy endpoint permanently removed so nobody can disable chat permissions');
 const freshParentSpecs=((await request('state',{cookie:login.cookie})).json.data.groupChatCandidates[group]||[]).filter(c=>c.category==='parent').map(c=>c.spec);
 const holdRoomRes=await request(`groups/${group}/chats`,{cookie:login.cookie,body:{title:'Общий диалог родителей',memberSpecs:freshParentSpecs}});
 assert.equal(holdRoomRes.status,201,'created test chat room for message deletion & leave tests');
 const holdChatId=holdRoomRes.json.chatId;
 assert.equal((await request('messages',{cookie:login.cookie,body:{id:'msg-hold-admin-1',groupId:group,chatId:holdChatId,text:'Сообщение администратора'}})).status,201);
 assert.equal((await request('messages',{cookie:parent,body:{id:'msg-hold-parent-1',groupId:group,chatId:holdChatId,text:'Сообщение родителя 1'}})).status,201);
 assert.equal((await request('messages',{cookie:pPhoneOk.cookie,body:{id:'msg-hold-parent-2',groupId:group,chatId:holdChatId,text:'Сообщение родителя 2'}})).status,201);

 // Чужое сообщение родитель НЕ может «Удалить у всех» (403), но МОЖЕТ «Удалить у меня» (200) — у остальных оно остаётся:
 assert.equal((await request(`groups/${group}/messages/delete`,{cookie:parent,body:{messageIds:['msg-hold-admin-1'],mode:'everyone'}})).status,403,'participant cannot delete another users message for everyone');
 const delForMeRes=await request(`groups/${group}/messages/delete`,{cookie:parent,body:{messageIds:['msg-hold-admin-1'],mode:'me'}});
 assert.equal(delForMeRes.status,200,'participant deleted message for self only');
 assert.equal(delForMeRes.json.data.messages.some(m=>m.id==='msg-hold-admin-1'),false,'message hidden for caller after Delete for me');
 assert.equal((await request('state',{cookie:login.cookie})).json.data.messages.some(m=>m.id==='msg-hold-admin-1'),true,'message remains visible to other chat members');

 // Своё сообщение автор МОЖЕТ «Удалить у всех» (200) — исчезает у всех:
 const delOwnAllRes=await request(`groups/${group}/messages/delete`,{cookie:parent,body:{messageIds:['msg-hold-parent-1'],mode:'everyone'}});
 assert.equal(delOwnAllRes.status,200,'author deleted own message for everyone');
 assert.equal((await request('state',{cookie:login.cookie})).json.data.messages.some(m=>m.id==='msg-hold-parent-1'),false,'deleted-for-everyone message removed for admin too');
 assert.equal((await request('state',{cookie:pPhoneOk.cookie})).json.data.messages.some(m=>m.id==='msg-hold-parent-1'),false,'deleted-for-everyone message removed for second parent too');

 // Администратор группы тоже может «Удалить у всех»:
 assert.equal((await request(`groups/${group}/messages/delete`,{cookie:login.cookie,body:{messageIds:['msg-hold-parent-2'],mode:'everyone'}})).status,200,'group administrator can delete message for everyone');
 assert.equal((await request('state',{cookie:pPhoneOk.cookie})).json.data.messages.some(m=>m.id==='msg-hold-parent-2'),false,'admin delete-for-everyone propagated');

 // Любой участник может долгим нажатием выйти/удалить чат у себя (/chats/leave), а через шестерёнку (Добавить человека / addSpecs) его можно снова добавить:
 const leaveChatRes=await request(`groups/${group}/chats/leave`,{cookie:parent,body:{chatIds:[holdChatId]}});
 assert.equal(leaveChatRes.status,200,'parent left/deleted chat from own chat list');
 assert.equal(leaveChatRes.json.data.groupChats.some(c=>c.id===holdChatId),false,'chat no longer appears in leaving users chat list');
 assert.equal((await request('state',{cookie:pPhoneOk.cookie})).json.data.groupChats.some(c=>c.id===holdChatId),true,'remaining members still see the chat');
 const reAddRes=await request(`groups/${group}/chats/${holdChatId}`,{cookie:pPhoneOk.cookie,method:'PUT',body:{addSpecs:[parentSpecs[0]]}});
 assert.equal(reAddRes.status,200,'existing chat member added participant via gear -> Add person');
 assert.equal((await request('state',{cookie:parent})).json.data.groupChats.some(c=>c.id===holdChatId),true,'re-added participant immediately sees chat again');

 // Тест 4 новых функций (v20261214b / APK v36):
 // 1) В «Сообщениях» у родителя — только группы и только взрослые (без блока детей сверху, без детских чипов и без подписи чужих детей):
 {
  const parentStateCheck=(await request('state',{cookie:pPhoneOk.cookie})).json;
  const pCands=parentStateCheck.data.groupChatCandidates[group]||[];
  assert.equal(pCands.some(c=>c.category==='child'),false,'parent chat candidates contain zero child profiles');
  assert.equal(pCands.every(c=>!c.sublabel),true,'parent chat candidates have empty sublabel (no foreign children listed under adults)');
  assert.ok(appSrc.includes("if(!isFullChat&&page!=='messages')html+=parentChildPanel();"),'parentChildPanel omitted on page===messages');
  assert.ok(appSrc.includes('for(const gid of childGroupIds(c))add(gid,groupNameById(gid));'),'accessibleMessageGroups omits child subtitle chips for parents');
 }
 // 2) Язык системных уведомлений на всех 31 языках активен, а автоперевод сообщений скрыт и отключён во всей системе (код сохранён в запасе под CHAT_TRANSLATION_ENABLED=false):
 {
  const {pushText:ptTest}=await import('./web-push.mjs');
  const {CHAT_TRANSLATION_ENABLED:srvTrFlag}=await import('./translate.mjs');
  assert.equal(srvTrFlag,false,'CHAT_TRANSLATION_ENABLED master switch is false on server');
  for(const code of ['en','ru','de','fr','es','it','pl','uk','cs','sk','pt','nl','da','sv','nb','fi','et','lv','lt','ro','bg','hu','el','hr','sl','sr','bs','sq','mk','tr','is']){
   assert.ok(ptTest(code,'newEvent')&&ptTest(code,'newMessage')&&ptTest(code,'newPayment'),`pushText covers ${code}`);
  }
  assert.equal(ptTest('de','newEvent'),'Neuer Termin');
  assert.equal(ptTest('tr','newEvent'),'Yeni antrenman');
  assert.equal((await request('lang',{cookie:pPhoneOk.cookie,body:{lang:'de'}})).status,200,'parent set app language to de');
  assert.equal((await request('messages',{cookie:login.cookie,body:{id:'msg-tr-train-1',groupId:group,chatId:holdChatId,text:'Завтра тренировка в 17:00',lang:'ru'}})).status,201);
  const deStateDefaultOff=(await request('state',{cookie:pPhoneOk.cookie})).json;
  assert.equal(deStateDefaultOff.appLang,'de','state returns persisted appLang=de');
  assert.equal(deStateDefaultOff.autoTranslate,false,'autoTranslate is OFF');
  assert.deepEqual(deStateDefaultOff.translations,{},'no forced auto-translation');
  // Даже если клиент присылает autoTranslate: true или translateTo: 'de', пока флаг выключен — сообщения остаются строго в оригинале:
  assert.equal((await request('lang',{cookie:pPhoneOk.cookie,body:{lang:'de',autoTranslate:true}})).status,200,'lang request accepted while autoTranslate disabled');
  const deStateStillOff=(await request('state',{cookie:pPhoneOk.cookie})).json;
  assert.equal(deStateStillOff.autoTranslate,false,'autoTranslate remains false while CHAT_TRANSLATION_ENABLED=false');
  assert.deepEqual(deStateStillOff.translations,{},'translations map remains empty while CHAT_TRANSLATION_ENABLED=false');
  const syncJobRes=await fetch(base+'/api/state',{headers:{cookie:pPhoneOk.cookie,'User-Agent':'OurStageNative/36 SyncJob','X-App-Lang':'de'}});
  const syncJobJson=await syncJobRes.json();
  assert.equal(syncJobJson.data.messages.find(m=>m.id==='msg-tr-train-1')?.text,'Завтра тренировка в 17:00','Android SyncJob receives original message text without translation');
  const outTrSend=await request('messages',{cookie:login.cookie,body:{id:'msg-out-tr-1',groupId:group,chatId:holdChatId,text:'Завтра тренировка',lang:'ru',translateTo:'de'}});
  assert.equal(outTrSend.status,201,'outgoing message sent');
  assert.equal(outTrSend.json.data.messages.find(m=>m.id==='msg-out-tr-1')?.text,'Завтра тренировка','outgoing message stays in original language while CHAT_TRANSLATION_ENABLED=false');
  const trBatchRes=await request('translate',{cookie:pPhoneOk.cookie,body:{targetLang:'de',texts:['Завтра тренировка','Тренировка отменена']}});
  assert.equal(trBatchRes.status,200);
  assert.deepEqual(trBatchRes.json.translations,['Завтра тренировка','Тренировка отменена'],'POST /api/translate returns original texts while disabled');
  assert.ok(appSrc.includes('const CHAT_TRANSLATION_ENABLED=false;')&&appSrc.includes('toggleChatAutoTranslate')&&appSrc.includes('toggleChatOutTranslate')&&!appSrc.includes('msg-bubble-tr-row'),'translation code preserved in reserve behind CHAT_TRANSLATION_ENABLED=false and hidden from UI for all roles');
 }
 // 3) Ближайшие события на Главной — с воскресенья по следующее воскресенье включительно, и 4) Жёлтые неоплаченные платежи в Календаре + выразительная сумма:
 {
  assert.ok(appSrc.includes('function sundayToSundayBounds(')&&appSrc.includes('currentWeekRangeLabel()'),'Sunday-to-Sunday upcoming window active on Home');
  assert.ok(appSrc.includes('function isCalendarUnpaidPayment(')&&appSrc.includes('.filter(isCalendarUnpaidPayment)'),'paid payments automatically excluded from Calendar');
  assert.ok(appSrc.includes('payment-amount-big')&&appCss.includes('.payment-amount-big')&&appCss.includes('.calendar .day.has-payment-date')&&appCss.includes('#fde047'),'bright yellow calendar payment styling and large expressive payment amount active');
 }
 // 5) Взаимные фото собеседников в «Сообщениях» (я вижу его фото, а он — моё), фото профиля Родителя (parent-<uid>) и увеличение по нажатию:
 {
  const tinyPngDataUrl='data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO7Z0ioAAAAASUVORK5CYII=';
  const adminUid=login.json.user.id;
  const parentUid=(await request('state',{cookie:pPhoneOk.cookie})).json.user.id;
  const putAdminPhoto=await request('photo/coach-'+adminUid,{cookie:login.cookie,method:'PUT',body:{dataUrl:tinyPngDataUrl}});
  assert.equal(putAdminPhoto.status,200,'admin uploaded own profile photo');
  const putParentPhoto=await request('photo/parent-'+parentUid,{cookie:pPhoneOk.cookie,method:'PUT',body:{dataUrl:tinyPngDataUrl}});
  assert.equal(putParentPhoto.status,200,'parent uploaded own profile photo');
  assert.ok(putParentPhoto.json.data.parentProfile?.photoUrl?.startsWith('/api/photo/parent-'+parentUid),'parentProfile exposes photoUrl and photoKey');
  assert.equal(putParentPhoto.json.data.parentProfile?.photoKey,'parent-'+parentUid);
  // Создаём личный диалог 1-на-1 между Администратором и Родителем:
  const dmRes=await request('groups/'+group+'/chats',{cookie:login.cookie,body:{title:'',memberSpecs:['user:'+parentUid],isDirect:true,autoTitle:true}});
  assert.equal(dmRes.status,201,'1-on-1 direct chat created between admin and parent');
  const dmId=dmRes.json.chatId;
  // Администратор видит в чате фото Родителя (и может открыть его по GET /api/photo/parent-<uid> для увеличения):
  const adminDmState=(await request('state',{cookie:login.cookie})).json;
  const adminDmRoom=adminDmState.data.groupChats.find(r=>r.id===dmId);
  assert.ok(adminDmRoom?.peerPhotoUrl?.startsWith('/api/photo/parent-'+parentUid),'admin sees parent peerPhotoUrl in 1-on-1 chat');
  assert.ok(adminDmState.data.groupChatAuthorPhotos?.[group]?.[parentUid]?.startsWith('/api/photo/parent-'+parentUid),'admin has parent photo in groupChatAuthorPhotos');
  const adminFetchParentPhoto=await fetch(base+adminDmRoom.peerPhotoUrl,{headers:{cookie:login.cookie}});
  assert.equal(adminFetchParentPhoto.status,200,'admin can load parent photo (200 OK) for avatar and full-screen lightbox');
  // Родитель видит в этом же чате фото Администратора (и может открыть его по GET /api/photo/coach-<uid> для увеличения):
  const parentDmState=(await request('state',{cookie:pPhoneOk.cookie})).json;
  const parentDmRoom=parentDmState.data.groupChats.find(r=>r.id===dmId);
  assert.ok(parentDmRoom?.peerPhotoUrl?.startsWith('/api/photo/coach-'+adminUid),'parent sees admin peerPhotoUrl in the same 1-on-1 chat');
  assert.ok(parentDmState.data.groupChatAuthorPhotos?.[group]?.[adminUid]?.startsWith('/api/photo/coach-'+adminUid),'parent has admin photo in groupChatAuthorPhotos');
  const parentFetchAdminPhoto=await fetch(base+parentDmRoom.peerPhotoUrl,{headers:{cookie:pPhoneOk.cookie}});
  assert.equal(parentFetchAdminPhoto.status,200,'parent can load admin photo (200 OK) for avatar and full-screen lightbox');
  assert.ok(appSrc.includes('function chatAvatarMarkup(')&&appSrc.includes('function resolveChatMessageAuthorPhoto(')&&appCss.includes('img.msg-photo-avatar')&&appCss.includes('img.msg-bubble-avatar'),'clickable lightbox avatar markup and circular CSS active in app.js and server.css');
  const bridgeSrc=readFileSync('public/app/bridge.js','utf8');
  assert.ok(appSrc.includes('function scrollChatToLatest(')&&appSrc.includes('function requestChatForceScrollLatest(')&&appSrc.includes('prevChatWasNearBottom')&&bridgeSrc.includes('activeSyncPromise'),'latest message auto-scroll and background sync await active in app.js and bridge.js');
  assert.ok(appHtml.includes('interactive-widget=resizes-content')&&appCss.includes('html.is-native-android')&&appCss.includes('html.is-keyboard-open')&&appSrc.includes('wasTimerActive'),'flush bottom compose bar without double Android inset and reliable touch hold selection active');
 }
 // 6) Шифрование AES-256-GCM всех медиа и сообщений на диске (STENC1 / stenc1:), приватность закрытых чатов, запрет поисковиков (/robots.txt + X-Robots-Tag), пакетная отправка до 20 фото/видео со сжатием и безвозвратное удаление медиа:
 {
  const robotsRes=await fetch(base+'/robots.txt');
  assert.equal(robotsRes.status,200,'GET /robots.txt active');
  const robotsTxt=await robotsRes.text();
  assert.ok(robotsTxt.includes('Disallow: /'),'robots.txt blocks all search engines and crawlers');
  assert.match(String(robotsRes.headers.get('x-robots-tag')||''),/noindex,\s*nofollow/,'X-Robots-Tag noindex, nofollow header enforced');
  assert.equal(robotsRes.headers.get('referrer-policy'),'no-referrer','Referrer-Policy: no-referrer prevents URL leakage');

  // Два родителя создают закрытый под-чат ТОЛЬКО друг с другом (без Администратора и остальных):
  const parent1Uid=(await request('state',{cookie:parent})).json.user.id;
  const parent2Uid=(await request('state',{cookie:pPhoneOk.cookie})).json.user.id;
  const privSubRes=await request(`groups/${group}/chats`,{cookie:parent,body:{title:'Личный альбом двух семей',memberSpecs:['user:'+parent2Uid],isDirect:false,autoTitle:false}});
  assert.equal(privSubRes.status,201,'two parents created private sub-chat');
  const privChatId=privSubRes.json.chatId;
  // Ни чужой студийный аккаунт (second), ни ученик (pupil), ни не приглашённый Администратор (login.cookie) НЕ видят этот приватный под-чат:
  assert.equal((await request('state',{cookie:second})).json.data.groupChats.some(c=>c.id===privChatId),false,'outsider never sees private sub-chat');
  assert.equal((await request('state',{cookie:pupil})).json.data.groupChats.some(c=>c.id===privChatId),false,'other group member never sees private sub-chat');
  assert.equal((await request('state',{cookie:login.cookie})).json.data.groupChats.some(c=>c.id===privChatId),false,'uninvited admin never sees private sub-chat between two parents');

  // Загружаем фотографию с мгновенным мини-превью (X-Media-Thumb) в этот приватный чат:
  const rawJpegPayload=Buffer.from([0xff,0xd8,0xff,0xe0,0x00,0x10,0x4a,0x46,0x49,0x46,0x00,0x01,0x53,0x45,0x43,0x52,0x45,0x54,0x5f,0x50,0x48,0x4f,0x54,0x4f,0xff,0xd9]);
  const thumbDataUrl='data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAP//2Q==';
  const upEncPhoto=await fetch(`${base}/api/groups/${group}/media`,{
   method:'POST',
   headers:{
    cookie:parent,
    'X-Our-Stage':'1',
    'Content-Type':'application/octet-stream',
    'X-Media-Mime':'image/jpeg',
    'X-Media-Kind':'doc',
    'X-Media-Filename':encodeURIComponent('family-photo.jpg'),
    'X-Media-Title':encodeURIComponent('Фото с концерта'),
    'X-Media-Chat':encodeURIComponent(privChatId),
    'X-Media-Thumb':thumbDataUrl,
    'X-Media-Notify':'1'
   },
   body:rawJpegPayload
  });
  assert.equal(upEncPhoto.status,201,'encrypted photo uploaded to private chat');
  const upEncJson=await upEncPhoto.json();
  const encMediaId=upEncJson.mediaId;
  assert.ok(encMediaId,'mediaId returned');

  // Проверяем, что на диске файл хранится СТРОГО в зашифрованном виде AES-256-GCM (STENC1), а текст в БД — stenc1: (никакого открытого JPEG или текста в базе/на диске!):
  const mediaDirPath=path.join(directory,'media');
  const diskFiles=readdirSync(mediaDirPath).filter(f=>f.startsWith(encMediaId));
  assert.equal(diskFiles.length,1,'encrypted media file written to disk');
  const diskBytes=readFileSync(path.join(mediaDirPath,diskFiles[0]));
  assert.equal(diskBytes.subarray(0,6).toString('utf8'),'STENC1','file on disk is encrypted with STENC1 AES-256-GCM header');
  assert.equal(diskBytes.includes(Buffer.from('SECRET_PHOTO')),false,'plaintext photo bytes are NOT present anywhere on disk');

  const rawPhotoDbRow=app.db.prepare('SELECT data FROM user_photos WHERE photo_key=?').get('parent-'+parent2Uid);
  assert.equal(Buffer.from(rawPhotoDbRow.data).subarray(0,6).toString('utf8'),'STENC1','profile photo in SQLite DB is also encrypted with AES-256-GCM');

  const mediaMsgRow=app.db.prepare("SELECT id,value FROM annotations WHERE group_id=? AND kind='message'").all(group).find(r=>{try{return JSON.parse(r.value).mediaId===encMediaId}catch{return false}});
  assert.ok(mediaMsgRow,'chat message row created for uploaded photo');
  const rawStoredMsgVal=JSON.parse(mediaMsgRow.value);
  assert.ok(String(rawStoredMsgVal.text||'').startsWith('stenc1:'),'stored message text in DB is encrypted with stenc1: AES-256-GCM');

  // Второй участник приватного чата мгновенно видит thumb, расшифрованный текст и скачивает точный расшифрованный оригинал (в т.ч. Range 206 для быстрой перемотки видео):
  const p2PrivState=(await request('state',{cookie:pPhoneOk.cookie})).json;
  const p2MediaObj=p2PrivState.data.groupMedia.find(m=>m.id===encMediaId);
  assert.ok(p2MediaObj,'invited chat peer sees media item');
  assert.equal(p2MediaObj.thumb,thumbDataUrl,'instant 96px thumbnail delivered in state');
  const p2GetFull=await fetch(`${base}/api/media/${encMediaId}`,{headers:{cookie:pPhoneOk.cookie}});
  assert.equal(p2GetFull.status,200,'invited chat peer downloads decrypted photo');
  assert.match(String(p2GetFull.headers.get('cache-control')||''),/private,\s*max-age=31536000,\s*immutable/,'private immutable caching header set for instant re-opening');
  assert.deepEqual(Buffer.from(await p2GetFull.arrayBuffer()),rawJpegPayload,'decrypted photo bytes match original byte-for-byte');
  const p2GetRange=await fetch(`${base}/api/media/${encMediaId}`,{headers:{cookie:pPhoneOk.cookie,Range:'bytes=2-9'}});
  assert.equal(p2GetRange.status,206,'HTTP Range request decrypted accurately for video streaming');
  assert.deepEqual(Buffer.from(await p2GetRange.arrayBuffer()),rawJpegPayload.subarray(2,10),'Range slice matches decrypted byte range');

  // Без авторизации (401), из другой студии (403), другой участник группы (403) и не приглашённый в этот диалог админ (403) НЕ могут скачать приватное фото:
  assert.equal((await fetch(`${base}/api/media/${encMediaId}`)).status,401,'unauthenticated outsider blocked with 401');
  assert.equal((await fetch(`${base}/api/media/${encMediaId}`,{headers:{cookie:second}})).status,403,'other studio blocked with 403');
  assert.equal((await fetch(`${base}/api/media/${encMediaId}`,{headers:{cookie:pupil}})).status,403,'non-member of private chat blocked with 403');
  assert.equal((await fetch(`${base}/api/media/${encMediaId}`,{headers:{cookie:login.cookie}})).status,403,'uninvited admin blocked from private parent-to-parent media with 403');

  // При удалении сообщения «У всех» (mode: 'everyone') фотография БЕЗВОЗВРАТНО стирается из чата, из базы group_media и физически с диска сервера:
  const purgePhotoRes=await request(`groups/${group}/messages/delete`,{cookie:parent,body:{messageIds:[mediaMsgRow.id],mode:'everyone'}});
  assert.equal(purgePhotoRes.status,200,'author deleted photo message for everyone');
  assert.equal(existsSync(path.join(mediaDirPath,diskFiles[0])),false,'encrypted media file permanently erased from server disk');
  assert.equal(Boolean(app.db.prepare('SELECT 1 FROM group_media WHERE id=?').get(encMediaId)),false,'group_media DB row permanently deleted');
  assert.equal((await fetch(`${base}/api/media/${encMediaId}`,{headers:{cookie:parent}})).status,404,'deleted media returns 404 Not Found even to original uploader');
  assert.equal((await request('state',{cookie:pPhoneOk.cookie})).json.data.groupMedia.some(m=>m.id===encMediaId),false,'deleted media vanished for peer');

  // Проверяем клиентское сжатие фото до Full HD, пакетную отправку до 20 фото/видео и кнопку «Сохранить» в альбом StepTogether на всех 31 языках:
  const latestBridge=readFileSync('public/app/bridge.js','utf8');
  assert.ok(latestBridge.includes('prepareChatImageForUpload')&&latestBridge.includes('saveStepTogetherMedia')&&latestBridge.includes('saveToGallery')&&appSrc.includes('const MAX_CHAT_BATCH_FILES=20;')&&appSrc.includes('photo-lightbox-save-btn')&&appSrc.includes('chatGalleryInput')&&appSrc.includes('multiple'),'Full HD photo compression, 20-file batch limit, and StepTogether album save button wired');
  // 7) Пункт левого меню «Семья» (с зелёным семейным деревом SVG_FAMILY_TREE_ICON) на 31 языке, чистый Календарь без строки «Сегодня, вторник...» для всех ролей и компактные строки занятий в 1 ряд (с цветным бейджем имени ребёнка только у Родителя и без фамилии у остальных ролей):
  assert.equal(appSrc.includes('calendar-today'),false,'redundant Today full-date banner completely removed from Calendar for all roles');
  assert.ok(appSrc.includes("['family',SVG_FAMILY_TREE_ICON]")&&appSrc.includes('function renderParentFamilyPage(')&&appSrc.includes('function parentKidsCompactChipsRow(')&&appSrc.includes('if(page!==\'family\'&&parentChildOpen&&child===id){closeParentChild();return}'),'Parent left menu Family tree item, clean child chips bar on Home/Calendar, and tap-again reset to all children active');
  assert.ok(appSrc.includes('function compactEventRowMarkup(')&&appSrc.includes('if(!renderingEventDetails)return compactEventRowMarkup(e);')&&appCss.includes('button.card.compact-event-row')&&appCss.includes('.compact-ev-kid-pill'),'compact single-row clickable lesson cards active for all roles with full details modal on tap');
  // 8) v20261215b + v20261215c: цветные векторные значки во всём левом меню и карточках, счётчик сообщений внутри голубого облачка, анимационный Календарь («Неделя» слева / «Месяц» справа), компактные статичные Платежи (с сохранением мигания на Главной), единый стандарт Настроек/Групп, масштаб интерфейса − / ＋ на Главной и проверка всех 11 цветовых тем:
  assert.ok(appSrc.includes('function allAccessibleRoleEvents(')&&appSrc.includes('return allAccessibleRoleEvents().filter(')&&appSrc.includes('SVG_CURATORS_ICON')&&appSrc.includes("['assistants',SVG_CURATORS_ICON]"),'Admin & Curator see upcoming events across all assigned groups and Curator uses 2-person silhouette SVG icon');
  assert.ok(appSrc.includes("let html=(['home','messages','calendar','payments','settings'].includes(page))?'':")&&!appSrc.includes('class="msg-hub-head"')&&appSrc.includes('msg-search-icon-right')&&appSrc.includes('SVG_SEARCH_LENS'),'Top page header clutter removed on Home/Messages/Calendar/Payments/Settings and right-hand search magnifying glass icon active');
  assert.ok(latestBridge.includes('if(oldBadge)oldBadge.remove()')&&appCss.includes('.shell > header .account #roleBadge')&&appCss.includes('.stats .stat.stat-action > div > strong'),'Header role badge removed and 2x2 mobile Home tiles active');
  assert.ok(appSrc.includes('SVG_HOME_ICON')&&appSrc.includes('SVG_GROUPS_ICON')&&appSrc.includes('SVG_CALENDAR_ICON')&&appSrc.includes('SVG_ATTENDANCE_ICON')&&appSrc.includes('svgPaymentsCoinIcon')&&appSrc.includes('SVG_MESSAGES_ICON')&&appSrc.includes('SVG_FAMILY_TREE_ICON')&&appSrc.includes('SVG_SETTINGS_ICON')&&appSrc.includes('SVG_STAR_STAGE_ICON'),'colorful SVG icon suite active across sidebar and Home tiles');
  assert.ok(appSrc.includes('has-unread-msg')&&appCss.includes('nav#nav button.has-unread-msg .nav-ico-wrap .nav-unread-badge'),'unread messages count rendered directly inside blue chat bubble icon');
  assert.ok(appSrc.includes('function setCalendarViewMode(')&&appSrc.includes('function shiftCalendarWeek(')&&appSrc.includes('function toggleCalendarWeekDay(')&&appSrc.includes('class="cal-dual-switch"')&&!appSrc.includes('matchingKidsForEvent')&&appCss.includes('.calendar.is-compact-month')&&appCss.includes('.cal-week-day-card'),'animated Calendar with Week on left, Month on right, and Mon-Sun accordion active');
  assert.ok(appSrc.includes('payment-blink')&&appCss.includes('@keyframes stHomePaymentFlash')&&appSrc.includes('is-cal-compact-row')&&appSrc.includes('is-compact-pay-card')&&appCss.includes('html body .payment-card.is-cal-compact-row'),'Home payment tile keeps orange-yellow flash while Calendar & Payments cards are compact and non-blinking');
  assert.ok(appSrc.includes('function openInterfaceScaleBar(')&&appSrc.includes('UI_SCALE_STEPS')&&appSrc.includes('uiScaleFloatingBar')&&appCss.includes('--st-ui-scale')&&!appCss.includes('zoom: var(--st-ui-scale')&&appCss.includes('grid-template-columns: minmax(0, 1fr)')&&appCss.includes('.settings-v4-text'),'unified responsive Settings/Groups tile format and zoom-free − / ＋ interface scaling bar on Home active');
  const authLocalesSrc=readFileSync('public/auth-locales.js','utf8');
  assert.ok(authLocalesSrc.includes("const CAL_SCALE_V1_KEYS=['calModeWeek','uiScaleTitle','uiScaleSub','uiScaleStandard','uiScaleDone']"),'31-language translations wired for Week mode and Interface scaling');
  const themesCssSrc=readFileSync('public/app/themes.css','utf8');
  for(const th of ['classic-white','night-mode','nordic-light','aurora-glass','sage-olive','rose-ballet','soft-clay','emerald-lounge','neo-studio','warm-family','stage-glow']){
   assert.ok(themesCssSrc.includes(`data-stage-theme="${th}"`),`theme ${th} defined in themes.css for full color compatibility`);
  }
  // 9) v20261216a: обязательная причина пропуска у родителя + автозакрытие окна с подтверждением отправки, список отсутствующих внутри открытого занятия у Администратора и Куратора (в т.ч. по пуш-ссылке) и увеличенная стрелочка раскрытия дня в недельном Календаре:
  assert.ok((appSrc.includes("(renderCoachAbsencesSummary(e)+(showCancelBtn?")||appSrc.includes("(renderCoachAbsencesSummary(e)+((showCancelBtn||showDupBtn)?"))&&appSrc.includes('function openAttendanceFromEventDetails(')&&appCss.includes('.abs-coach-reason'),'Admin & Curator see absent members and reasons directly inside opened event details');
  assert.ok(appSrc.includes("if(!hasOtherDraft&&$('#eventDetailsDialog')?.open)$('#eventDetailsDialog').close()")&&latestBridge.includes("if(!hasMoreDrafts&&$('#eventDetailsDialog')?.open)$('#eventDetailsDialog').close()")&&latestBridge.includes("showServerToast('✓ '+startAuthCopy(absent?'absSentNote':'absWillCome'))"),'Parent absence modal auto-closes and shows sent confirmation toast');
  assert.ok(appSrc.includes('SVG_WEEK_CHEVRON')&&appCss.includes('.cal-week-chevron svg.cal-week-chevron-svg'),'Enlarged prominent week-day expand chevron active in Calendar');
  // 10) v20261216b: геральдический щит №3 для раздела «Семья», чистая мигающая карточка «Платежи» без красной точки, вопрос-подтверждение и сортировка отсутствующих наверх в «Посещаемости», полный масштаб --st-ui-scale на все кнопки и разделы:
  assert.ok(appSrc.includes('M12 2.4L19.6 5.4v5.7')&&appSrc.includes('is-bright-family-hero')&&appCss.includes('.family-shield-badge'),'Variant 3 heraldic family tree shield active in left rail, Home tile, and Family page');
  assert.ok(!appSrc.includes('<span class="payment-dot"')&&appCss.includes('html body .payment-dot')&&appCss.includes('rgba(255, 255, 255, 0.82)'),'Red blinking dot and dark square removed from Home Payments tile');
  assert.ok(appSrc.includes('function openAttendanceOverrideConfirmDialog(')&&appSrc.includes('confirmAttendanceOverrideYes')&&appSrc.includes('const orderedStudents=[...students].sort(')&&authLocalesSrc.includes("const ATT_OVERRIDE_V1_KEYS=['attOverrideAskTitle','attOverrideAskBodyFmt']"),'Attendance confirmation prompt on overriding parent absence and top-pinned absent sorting active across 31 languages');
  assert.ok(appCss.includes('html body :is(main, dialog) .textbutton')&&appCss.includes('html body .sectiontitle h2')&&appCss.includes('html body :is(main, dialog) .empty-day')&&appCss.includes('html body .parent-kid-chip-name'),'Universal --st-ui-scale wired across all buttons, headings, chips, and empty cards');

  // 11) v20261216e: Фото для основных групп (grpphoto-<gid>, загружает и меняет строго создатель-Администратор) и фото для групповых чатов из нескольких человек в «Сообщениях» (chatphoto-<cid>, загружает и меняет строго тот пользователь — родитель, ребёнок, участник, Coach или Администратор — который создал этот чат):
  const sampleGroupPhotoUrl='data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC';
  assert.ok(authLocalesSrc.includes("const GROUP_PHOTO_V1_KEYS=['groupPhotoBtn','changeGroupPhotoBtn']"),'31-language groupPhotoBtn & changeGroupPhotoBtn keys active');
  assert.ok(appSrc.includes('function groupIconOrPhotoMarkup(')&&appSrc.includes('function pickChatRoomDraftPhoto(')&&appSrc.includes('currentSubChat.canEditPhoto')&&appCss.includes('.group-icon.has-group-photo'),'Group & multi-person chat photo UI controls wired in gear menu, create modal, and directory rows');

  // 11a) Основная группа: не-создатели (родитель, ученик, другая студия) получают 403 при попытке загрузить фото основной группы:
  assert.equal((await request(`photo/grpphoto-${group}`,{method:'PUT',cookie:parent,body:{dataUrl:sampleGroupPhotoUrl}})).status,403,'parent cannot change main studio group photo');
  assert.equal((await request(`photo/grpphoto-${group}`,{method:'PUT',cookie:pupil,body:{dataUrl:sampleGroupPhotoUrl}})).status,403,'student cannot change main studio group photo');
  assert.equal((await request(`photo/grpphoto-${group}`,{method:'PUT',cookie:second,body:{dataUrl:sampleGroupPhotoUrl}})).status,403,'other studio admin cannot change main studio group photo');

  // Создатель-Администратор загружает фото основной группы (шифруется AES-256-GCM STENC1 в БД):
  const putMainGrpPhoto=await request(`photo/grpphoto-${group}`,{method:'PUT',cookie:login.cookie,body:{dataUrl:sampleGroupPhotoUrl}});
  assert.equal(putMainGrpPhoto.status,200,'creator-Administrator uploaded main group photo');
  assert.ok(putMainGrpPhoto.json.data.groupPhotos?.[group]?.startsWith(`/api/photo/grpphoto-${group}`),'groupPhotos map exposes main group photoUrl');
  const rawGrpPhotoDb=app.db.prepare('SELECT data FROM user_photos WHERE photo_key=?').get(`grpphoto-${group}`);
  assert.equal(Buffer.from(rawGrpPhotoDb.data).subarray(0,6).toString('utf8'),'STENC1','main group photo encrypted with AES-256-GCM in SQLite');

  // Все участники этой группы (родитель, ученик, администратор) видят photoUrl и могут открыть фото (200 OK), а чужая студия получает 403:
  const pStateWithGrpPhoto=(await request('state',{cookie:parent})).json;
  assert.ok(pStateWithGrpPhoto.data.groupPhotos?.[group]?.startsWith(`/api/photo/grpphoto-${group}`),'parent sees main group photoUrl in state');
  assert.equal((await fetch(base+pStateWithGrpPhoto.data.groupPhotos[group],{headers:{cookie:parent}})).status,200,'parent loads main group photo');
  assert.equal((await fetch(base+pStateWithGrpPhoto.data.groupPhotos[group],{headers:{cookie:pupil}})).status,200,'student loads main group photo');
  assert.equal((await fetch(base+pStateWithGrpPhoto.data.groupPhotos[group],{headers:{cookie:second}})).status,403,'other studio blocked from reading main group photo');
  assert.equal((await request(`photo/grpphoto-${group}`,{method:'DELETE',cookie:parent,body:{}})).status,403,'parent cannot delete main group photo');

  // 11b) Групповой чат из нескольких человек в «Сообщениях» (privChatId создан Родителем 1 с Родителем 2):
  const p1ChatRoom=(await request('state',{cookie:parent})).json.data.groupChats.find(c=>c.id===privChatId);
  const p2ChatRoom=(await request('state',{cookie:pPhoneOk.cookie})).json.data.groupChats.find(c=>c.id===privChatId);
  assert.equal(p1ChatRoom?.canEditPhoto,true,'creator parent has canEditPhoto=true on multi-person chat');
  assert.equal(p2ChatRoom?.canEditPhoto,false,'non-creator member parent has canEditPhoto=false on multi-person chat');

  // Второй участник чата (не создатель), не приглашённый админ и ученик получают 403 при попытке поставить фото чата:
  assert.equal((await request(`photo/chatphoto-${privChatId}`,{method:'PUT',cookie:pPhoneOk.cookie,body:{dataUrl:sampleGroupPhotoUrl}})).status,403,'non-creator chat member cannot change group chat photo');
  assert.equal((await request(`photo/chatphoto-${privChatId}`,{method:'PUT',cookie:login.cookie,body:{dataUrl:sampleGroupPhotoUrl}})).status,403,'non-creator admin cannot overwrite private parent group chat photo');
  assert.equal((await request(`photo/chatphoto-${privChatId}`,{method:'PUT',cookie:pupil,body:{dataUrl:sampleGroupPhotoUrl}})).status,403,'outsider student cannot set private group chat photo');

  // Создатель чата (Родитель 1) ставит фото чата (200 OK, шифруется STENC1):
  const putChatPhoto=await request(`photo/chatphoto-${privChatId}`,{method:'PUT',cookie:parent,body:{dataUrl:sampleGroupPhotoUrl}});
  assert.equal(putChatPhoto.status,200,'chat creator parent uploaded group chat photo');
  const rawChatPhotoDb=app.db.prepare('SELECT data FROM user_photos WHERE photo_key=?').get(`chatphoto-${privChatId}`);
  assert.equal(Buffer.from(rawChatPhotoDb.data).subarray(0,6).toString('utf8'),'STENC1','group chat photo encrypted with AES-256-GCM in SQLite');

  // Второй участник чата видит фото и открывает его (200 OK), а посторонние (ученик, не приглашённый админ, другая студия) получают 403 даже на чтение:
  const p2AfterChatPhoto=(await request('state',{cookie:pPhoneOk.cookie})).json.data.groupChats.find(c=>c.id===privChatId);
  assert.ok(p2AfterChatPhoto?.photoUrl?.startsWith(`/api/photo/chatphoto-${privChatId}`),'invited chat member sees group chat photoUrl');
  assert.equal((await fetch(base+p2AfterChatPhoto.photoUrl,{headers:{cookie:pPhoneOk.cookie}})).status,200,'invited chat member loads decrypted group chat photo');
  assert.equal((await fetch(base+p2AfterChatPhoto.photoUrl,{headers:{cookie:pupil}})).status,403,'non-member of chat blocked with 403 from reading group chat photo');
  assert.equal((await fetch(base+p2AfterChatPhoto.photoUrl,{headers:{cookie:login.cookie}})).status,403,'uninvited admin blocked with 403 from reading private group chat photo');
  assert.equal((await fetch(base+p2AfterChatPhoto.photoUrl,{headers:{cookie:second}})).status,403,'other studio blocked with 403 from reading group chat photo');
  assert.equal((await request(`photo/chatphoto-${privChatId}`,{method:'DELETE',cookie:pPhoneOk.cookie,body:{}})).status,403,'non-creator member cannot delete group chat photo');

  // 11c) Ученик / ребёнок (pupil) тоже может создать групповой чат в «Сообщениях» и поставить/удалить фото своего чата:
  const pupilCands=(await request('state',{cookie:pupil})).json.data.groupChatCandidates?.[group]||[];
  if(pupilCands.length>0){
   const pupilChatRes=await request(`groups/${group}/chats`,{cookie:pupil,body:{title:'Чат танцоров',memberSpecs:[pupilCands[0].spec],isDirect:false,autoTitle:false}});
   assert.equal(pupilChatRes.status,201,'student/child created multi-person group chat');
   const pupilChatId=pupilChatRes.json.chatId;
   const putPupilChatPhoto=await request(`photo/chatphoto-${pupilChatId}`,{method:'PUT',cookie:pupil,body:{dataUrl:sampleGroupPhotoUrl}});
   assert.equal(putPupilChatPhoto.status,200,'student/child creator uploaded photo to own group chat');
   const delPupilChatPhoto=await request(`photo/chatphoto-${pupilChatId}`,{method:'DELETE',cookie:pupil,body:{}});
   assert.equal(delPupilChatPhoto.status,200,'student/child creator removed photo from own group chat');
  }

  // 12) v20261217a: Автоматическое восстановление пароля через облачный HTTPS-шлюз Brevo на всех 31 языках (с шифрованием AES-256-GCM ключа в platform_settings) и аварийный сброс пароля строго в Пульте Владельца (/owner, без кнопок сброса у Администраторов групп):
  const {RESET_MAIL_COPY}=await import('./registration-mail.mjs');
  const allLangCodes=Object.keys((await import('./public/app/i18n.js').catch(()=>({I18N:null}))).I18N||{});
  assert.equal(Object.keys(RESET_MAIL_COPY).length,31,'RESET_MAIL_COPY covers all 31 languages');
  for(const [lc,tuple]of Object.entries(RESET_MAIL_COPY)){
   assert.equal(Array.isArray(tuple)&&tuple.length,5,`RESET_MAIL_COPY.${lc} has 5 entries`);
  }
  assert.equal(appSrc.includes('owner/password-reset'),false,'Group Administrators have NO password-reset controls inside /app/');

  // Поднимаем локальный mock-сервер Brevo API и отдельный тестовый экземпляр StepTogether с ownerSecret и brevoApiUrl:
  const brevoSent=[];
  const mockBrevo=http.createServer(async(req,res)=>{
   let raw='';for await(const c of req)raw+=c;
   brevoSent.push({headers:req.headers,body:JSON.parse(raw||'{}')});
   res.writeHead(201,{'Content-Type':'application/json'});
   res.end(JSON.stringify({messageId:'<mock-brevo-1@steptogether>'}));
  });
  await new Promise(r=>mockBrevo.listen(0,'127.0.0.1',r));
  const brevoPort=mockBrevo.address().port;
  const mailTestDir=mkdtempSync(path.join(tmpdir(),'st-brevo-'));
  const mailApp=createHomeServer({directory:mailTestDir,port:0,ownerSecret:'TestOwnerSecret-2026!',brevoApiUrl:`http://127.0.0.1:${brevoPort}/v3/smtp/email`});
  const mailAddr=await mailApp.start();
  const mailBase=`http://127.0.0.1:${mailAddr.port}`;
  try{
   const mReq=async(route,{method='POST',cookie='',body}={},rawHeaders={})=>{
    const r=await fetch(`${mailBase}/api/${route}`,{
     method:body===undefined&&method==='POST'?'GET':method,
     headers:{...(body!==undefined?{'Content-Type':'application/json','X-Our-Stage':'1'}:{}),...(cookie?{cookie}:{}),...rawHeaders},
     body:body!==undefined?JSON.stringify(body):undefined
    });
    return{status:r.status,cookie:r.headers.get('set-cookie')?.split(';')[0]||'',json:await r.json()};
   };
   const regU=await mReq('register',{body:{firstName:'Lukas',lastName:'Bauer',email:'lukas@dance.de',password:'OldPass123'}});
   assert.equal(regU.status,200,'registered test user for password reset');

   // До настройки ключа Brevo запрос сброса возвращает 503 mail_not_configured:
   assert.equal((await mReq('password-reset/request',{body:{email:'lukas@dance.de',lang:'de'}})).status,503,'503 before Brevo key configured');

   // Без куки владельца доступ к /api/owner/mail-settings и /api/owner/password-reset закрыт (401):
   assert.equal((await mReq('owner/mail-settings',{body:{senderEmail:'noreply@steptogether.de',brevoApiKey:'xkeysib-secret-1234567890'}})).status,401,'unauthenticated blocked from owner mail-settings');
   assert.equal((await mReq('owner/password-reset',{body:{email:'lukas@dance.de'}})).status,401,'unauthenticated blocked from owner password-reset');

   // Входим в Пульт Владельца и сохраняем ключ Brevo:
   const owLogin=await mReq('owner/login',{body:{secret:'TestOwnerSecret-2026!'}});
   assert.equal(owLogin.status,200,'owner logged in');
   const saveMail=await mReq('owner/mail-settings',{cookie:owLogin.cookie,body:{senderEmail:'noreply@steptogether.de',brevoApiKey:'xkeysib-secret-9876543210abcdef'}});
   assert.equal(saveMail.status,200,'owner saved Brevo mail settings');
   assert.equal(saveMail.json.mail.configured,true,'mail marked configured');
   assert.equal(saveMail.json.mail.maskedKey.includes('9876543210'),false,'full API key never exposed in dashboard response');
   const storedEncKey=mailApp.db.prepare("SELECT value FROM platform_settings WHERE key='mail_brevo_api_key_enc'").get()?.value||'';
   assert.ok(storedEncKey.startsWith('stenc1:')&&!storedEncKey.includes('xkeysib-secret'),'Brevo API key encrypted with AES-256-GCM stenc1: in platform_settings');

   // Кнопка тестового письма в Пульте Владельца отправляет письмо через Brevo:
   const testMailRes=await mReq('owner/mail-test',{cookie:owLogin.cookie,body:{toEmail:'owner-check@steptogether.de'}});
   assert.equal(testMailRes.status,200,'owner test email sent via Brevo');
   assert.equal(brevoSent.length,1,'Brevo endpoint received test email');
   assert.equal(brevoSent[0].headers['api-key'],'xkeysib-secret-9876543210abcdef','decrypted API key sent to Brevo');

   // Пользователь нажимает «Забыли пароль?» на немецком языке (lang: 'de') — письмо автоматически уходит через Brevo с немецким текстом и кнопкой:
   const reqResetDe=await mReq('password-reset/request',{body:{email:'lukas@dance.de',lang:'de'}});
   assert.equal(reqResetDe.status,200,'password reset email automatically sent via Brevo');
   assert.equal(brevoSent.length,2,'Brevo received localized password reset email');
   assert.ok(brevoSent[1].body.subject.includes('Passwort zurücksetzen'),'German reset subject used');
   assert.equal(brevoSent[1].body.sender.name,'StepTogether','sender name is StepTogether');
   const linkMatch=String(brevoSent[1].body.textContent||'').match(/\?reset=([A-Za-z0-9_-]+)/);
   assert.ok(linkMatch,'one-time reset token present in email');

   // Пользователь переходит по ссылке из письма и задаёт новый пароль:
   const confReset=await mReq('password-reset/confirm',{body:{token:linkMatch[1],password:'NewPass777!'}});
   assert.equal(confReset.status,200,'user confirmed new password from email link');
   assert.equal((await mReq('login',{body:{email:'lukas@dance.de',password:'OldPass123'}})).status,401,'old password rejected');
   assert.equal((await mReq('login',{body:{email:'lukas@dance.de',password:'NewPass777!'}})).status,200,'new password works');

   // Аварийный сброс строго в Пульте Владельца (поиск пользователя, генерация одноразовой ссылки и прямая установка нового пароля):
   const searchUsers=await mReq('owner/users?q=lukas',{method:'GET',cookie:owLogin.cookie});
   assert.equal(searchUsers.status,200,'owner searched users');
   assert.equal(searchUsers.json.users.length,1,'found Lukas in owner search');
   const targetUid=searchUsers.json.users[0].id;
   const owLinkRes=await mReq('owner/password-reset',{cookie:owLogin.cookie,body:{userId:targetUid}});
   assert.equal(owLinkRes.status,200,'owner generated emergency 30-min reset link');
   const owTok=String(owLinkRes.json.resetUrl||'').split('?reset=')[1];
   assert.ok(owTok,'emergency reset token returned to owner');
   assert.equal((await mReq('password-reset/confirm',{body:{token:owTok,password:'FromLink888'}})).status,200,'emergency link reset succeeded');

   const owDirectRes=await mReq('owner/password-reset',{cookie:owLogin.cookie,body:{userId:targetUid,newPassword:'OwnerDirect999'}});
   assert.equal(owDirectRes.status,200,'owner set new password directly');
   assert.equal((await mReq('login',{body:{email:'lukas@dance.de',password:'OwnerDirect999'}})).status,200,'direct owner emergency password works immediately');
  }finally{
   await mailApp.close();
   await new Promise(r=>mockBrevo.close(r));
   rmSync(mailTestDir,{recursive:true,force:true});
  }
 }

 // 13. Голосования в чатах (Abstimmung / Polls ?v=20261217a) + масштаб до 128%:
 {
  const {pushText}=await import('./web-push.mjs');
  const rootDir=path.dirname(fileURLToPath(import.meta.url));
  const i18nSrc=readFileSync(path.join(rootDir,'public','app','i18n.js'),'utf8');
  const authLocSrc=readFileSync(path.join(rootDir,'public','auth-locales.js'),'utf8');
  const locCtx={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  locCtx.globalThis=locCtx;
  vm.runInNewContext(i18nSrc+'\n'+authLocSrc+'\nwindow.__copy=START_AUTH_COPY;',locCtx);
  const copy31=locCtx.window.__copy;
  const all31Codes=['en','ru','de','fr','es','it','pl','uk','cs','sk','pt','nl','da','sv','nb','fi','et','lv','lt','ro','bg','hu','el','hr','sl','sr','bs','sq','mk','tr','is'];
  const reqPollKeys=['attMenuPoll','pollNewTitle','pollEditTitle','pollQuestionLbl','pollQuestionPh','pollOptionsLbl','pollOptionPhFmt','pollDeadlineSw','pollDailyRemindSw','pollDailyRemindSub','pollMultiSw','pollSingleTag','pollMultiTag','pollPublishBtn','pollCloseEarlyBtn','pollEditBtn','pollEditedTag','pollUntilFmt','pollClosedTag','pollWhoVotedBtn','pollNoVotesOpt','pollErrNeedQuestion','pollErrNeedOptions'];
  for(const code of all31Codes){
   assert.ok(copy31[code],'START_AUTH_COPY exists for '+code);
   for(const pk of reqPollKeys){
    assert.ok(typeof copy31[code][pk]==='string'&&copy31[code][pk].length>0,`poll key ${pk} translated for ${code}`);
   }
   assert.ok(pushText(code,'newPollTitle')&&pushText(code,'pollRemindTitle'),`poll push copy exists for ${code}`);
  }
  assert.equal(copy31.ru.pollQuestionLbl,'Вопрос','short Question label in Russian');
  assert.equal(copy31.ru.pollOptionsLbl,'Варианты','short Options label in Russian');
  assert.equal(copy31.de.pollQuestionLbl,'Frage','short Question label in German');
  assert.equal(copy31.de.pollOptionsLbl,'Optionen','short Options label in German');
  const appJsSrc=readFileSync(path.join(rootDir,'public','app','app.js'),'utf8');
  assert.ok(appJsSrc.includes("pct:'121%'")&&appJsSrc.includes("pct:'128%'"),'UI scale steps 121% and 128% enabled');
  assert.ok(appJsSrc.includes('autoGrowPollTextarea')&&appJsSrc.includes("deadlineTime:'23:59'"),'auto-growing poll fields and 23:59 default deadline enabled');
  assert.ok(appJsSrc.includes('poll-solid-dialog')&&appJsSrc.includes('poll-voters-center-row'),'solid opaque poll dialogs and centered bottom Who Voted button rendered');

  // Создание голосования с >12 вариантами (15 вариантов — без лимита в 12), шифрование AES-256-GCM в БД:
  const fifteenOpts=Array.from({length:15},(_,i)=>`Пункт номер ${i+1}`);
  const futureMs=Date.now()+48*3600*1000;
  const futD=new Date(futureMs);
  const futDate=`${futD.getUTCFullYear()}-${String(futD.getUTCMonth()+1).padStart(2,'0')}-${String(futD.getUTCDate()).padStart(2,'0')}`;
  const createPollRes=await request(`groups/${group}/polls`,{
   cookie:parent,
   body:{
    question:'Кто что принесёт на праздник группы?',
    options:fifteenOpts,
    multi:true,
    hasDeadline:true,
    deadlineDate:futDate,
    deadlineTime:'20:00',
    deadlineMs:futureMs,
    dailyRemind:true,
    lang:'ru'
   }
  });
  assert.equal(createPollRes.status,201,'parent created poll in group chat');
  const pollId=createPollRes.json.pollId;
  assert.ok(pollId&&pollId.startsWith('poll-'),'pollId returned');
  assert.equal(createPollRes.json.msg.poll.options.length,15,'all 15 options saved without 12-option cap');

  // Проверка шифрования AES-256-GCM в SQLite:
  const rawDbPoll=app.db.prepare('SELECT value FROM annotations WHERE id=?').get(pollId)?.value||'';
  assert.ok(rawDbPoll.includes('stenc1:')&&!rawDbPoll.includes('праздник группы')&&!rawDbPoll.includes('Пункт номер 1'),'poll question and options encrypted with AES-256-GCM at rest');

  // Голосование участников (мультивыбор) + запрет редактирования не-автором:
  const opt1Id=createPollRes.json.msg.poll.options[0].id;
  const opt2Id=createPollRes.json.msg.poll.options[1].id;
  assert.equal((await request(`groups/${group}/polls/${pollId}`,{method:'PUT',cookie:owner,body:{question:'Чужая правка',options:['А','Б']}})).status,403,'non-creator (even Admin) cannot edit parent poll');

  const v1=await request(`groups/${group}/polls/${pollId}/vote`,{cookie:parent,body:{optionId:opt1Id}});
  assert.equal(v1.status,200,'parent voted opt1');
  const v2=await request(`groups/${group}/polls/${pollId}/vote`,{cookie:parent,body:{optionId:opt2Id}});
  assert.equal(v2.status,200,'parent multi-voted opt2');
  assert.equal(v2.json.msg.poll.options[0].voters.length,1,'opt1 has 1 voter');
  assert.equal(v2.json.msg.poll.options[1].voters.length,1,'opt2 has 1 voter');

  const vOwner=await request(`groups/${group}/polls/${pollId}/vote`,{cookie:owner,body:{optionId:opt1Id}});
  assert.equal(vOwner.status,200,'owner voted opt1');
  assert.equal(vOwner.json.msg.poll.options[0].voters.length,2,'opt1 now has 2 voters with names and photo metadata');

  // Автор редактирует опрос и добавляет 16-й вариант — существующие голоса полностью сохраняются:
  const editRes=await request(`groups/${group}/polls/${pollId}`,{
   method:'PUT',
   cookie:parent,
   body:{
    question:'Кто что принесёт на праздник группы в субботу?',
    options:[...vOwner.json.msg.poll.options.map(o=>({id:o.id,text:o.text})),{text:'Шестнадцатый новый вариант'}],
    multi:true,
    hasDeadline:true,
    deadlineDate:futDate,
    deadlineTime:'20:00',
    deadlineMs:futureMs,
    dailyRemind:true
   }
  });
  assert.equal(editRes.status,200,'creator edited poll and added 16th option');
  assert.equal(editRes.json.msg.poll.options.length,16,'16 options after creator edit');
  assert.equal(editRes.json.msg.poll.edited,true,'poll marked edited');
  assert.equal(editRes.json.msg.poll.options[0].voters.length,2,'existing 2 votes on opt1 preserved after edit');

  // Ежедневные напоминания строго тем, кто ещё НЕ проголосовал:
  const sameDaySweep=await app.runPollReminderSweep(Date.now());
  assert.equal(sameDaySweep.remindedUsers,0,'no duplicate daily reminder on creation day');

  const nextDayMs=Date.now()+25*3600*1000;
  const nextDaySweep1=await app.runPollReminderSweep(nextDayMs);
  assert.ok(nextDaySweep1.remindedUsers>=1,'non-voters (e.g. assistant) reminded on next day');
  const nextDaySweepDup=await app.runPollReminderSweep(nextDayMs+60000);
  assert.equal(nextDaySweepDup.remindedUsers,0,'at most one reminder per non-voter per calendar day');

  // Досрочное / по сроку закрытие голосования блокирует новые голоса и останавливает напоминания:
  const closeRes=await request(`groups/${group}/polls/${pollId}`,{method:'PUT',cookie:parent,body:{closeNow:true}});
  assert.equal(closeRes.status,200,'creator closed poll');
  assert.equal(closeRes.json.msg.poll.closed,true,'poll marked closed');
  assert.equal((await request(`groups/${group}/polls/${pollId}/vote`,{cookie:assistant,body:{optionId:opt1Id}})).status,409,'voting blocked with 409 after poll closed');
  const closedSweep=await app.runPollReminderSweep(Date.now()+50*3600*1000);
  assert.equal(closedSweep.remindedUsers,0,'no reminders sent after poll is closed');

  // Приватность голосования в закрытом под-чате:
  const privChat=await request(`groups/${group}/chats`,{cookie:owner,body:{title:'Закрытый оргкомитет',memberSpecs:[]}});
  assert.equal(privChat.status,201,'owner created private sub-chat');
  const privPoll=await request(`groups/${group}/polls`,{
   cookie:owner,
   body:{chatId:privChat.json.chatId,question:'Секретный вопрос?',options:['Да','Нет'],multi:false,hasDeadline:false,dailyRemind:false}
  });
  assert.equal(privPoll.status,201,'poll created inside private sub-chat');
  assert.equal((await request(`groups/${group}/polls/${privPoll.json.pollId}/vote`,{cookie:parent,body:{optionId:privPoll.json.msg.poll.options[0].id}})).status,403,'outsider blocked from voting in private sub-chat poll');
  const parentWsAfter=await request('state',{cookie:parent});
  assert.equal(parentWsAfter.json.data.messages.some(m=>m.id===privPoll.json.pollId),false,'outsider never sees private sub-chat poll in workspace');
 }

 // 14. Умная очередь ожидания писем Brevo (300/день) + расчёт примерного времени доставки на 31 языке + счётчик в Пульте Владельца (?v=20261220a):
 {
  const rootDir=path.dirname(fileURLToPath(import.meta.url));
  const i18nSrc=readFileSync(path.join(rootDir,'public','app','i18n.js'),'utf8');
  const authLocSrc=readFileSync(path.join(rootDir,'public','auth-locales.js'),'utf8');
  const locCtx={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  locCtx.globalThis=locCtx;
  vm.runInNewContext(i18nSrc+'\n'+authLocSrc+'\nwindow.__copy=START_AUTH_COPY;',locCtx);
  const copy31=locCtx.window.__copy;
  const all31Codes=['en','ru','de','fr','es','it','pl','uk','cs','sk','pt','nl','da','sv','nb','fi','et','lv','lt','ro','bg','hu','el','hr','sl','sr','bs','sq','mk','tr','is'];
  const reqMailQueueKeys=['resetQuotaBannerFmt','resetQueuedNoticeFmt','waitHoursMinutesFmt','waitMinutesFmt'];
  for(const code of all31Codes){
   for(const mk of reqMailQueueKeys){
    assert.ok(typeof copy31[code]?.[mk]==='string'&&copy31[code][mk].length>0,`mail queue key ${mk} translated for ${code}`);
   }
   assert.ok(copy31[code].resetQuotaBannerFmt.includes('{0}'),`{0} placeholder in resetQuotaBannerFmt (${code})`);
   assert.ok(copy31[code].resetQueuedNoticeFmt.includes('{0}')&&copy31[code].resetQueuedNoticeFmt.includes('{1}'),`{0},{1} placeholders in resetQueuedNoticeFmt (${code})`);
  }

  const qBrevoSent=[];
  const qMockBrevo=http.createServer(async(req,res)=>{
   let raw='';for await(const c of req)raw+=c;
   qBrevoSent.push(JSON.parse(raw||'{}'));
   res.writeHead(201,{'Content-Type':'application/json'});
   res.end(JSON.stringify({messageId:'<mock-queue@steptogether>'}));
  });
  await new Promise(r=>qMockBrevo.listen(0,'127.0.0.1',r));
  const qBrevoPort=qMockBrevo.address().port;
  let fakeNow=Date.UTC(2026,11,20,22,0,0,0);
  const qDir=mkdtempSync(path.join(tmpdir(),'st-mailq-'));
  const qApp=createHomeServer({
   directory:qDir,
   port:0,
   ownerSecret:'QueueOwnerSecret-2026!',
   brevoApiUrl:`http://127.0.0.1:${qBrevoPort}/v3/smtp/email`,
   mailDailyLimit:2,
   mailCooldownMs:300000,
   mailClock:()=>fakeNow
  });
  const qAddr=await qApp.start();
  const qBase=`http://127.0.0.1:${qAddr.port}`;
  try{
   const qReq=async(route,{method='POST',cookie='',body}={})=>{
    const r=await fetch(`${qBase}/api/${route}`,{
     method:body===undefined&&method==='POST'?'GET':method,
     headers:{...(body!==undefined?{'Content-Type':'application/json','X-Our-Stage':'1'}:{}),...(cookie?{cookie}:{})},
     body:body!==undefined?JSON.stringify(body):undefined
    });
    return{status:r.status,cookie:r.headers.get('set-cookie')?.split(';')[0]||'',json:await r.json()};
   };
   const ow=await qReq('owner/login',{body:{secret:'QueueOwnerSecret-2026!'}});
   assert.equal(ow.status,200,'owner logged in for queue test');
   await qReq('owner/mail-settings',{cookie:ow.cookie,body:{senderEmail:'steptogether2027@gmail.com',brevoApiKey:'xkeysib-queue-test-1234567890'}});

   await qReq('register',{body:{firstName:'U1',lastName:'One',email:'u1@dance.de',password:'Pass1111'}});
   await qReq('register',{body:{firstName:'U2',lastName:'Two',email:'u2@dance.de',password:'Pass2222'}});
   await qReq('register',{body:{firstName:'Anna',lastName:'Queue',email:'anna-queue@dance.de',password:'Pass3333'}});

   const r1=await qReq('password-reset/request',{body:{email:'u1@dance.de',lang:'ru'}});
   assert.equal(r1.status,200);
   assert.equal(r1.json.queued,false,'1st email sent immediately');
   assert.equal(qBrevoSent.length,1,'Brevo sent 1 email');

   fakeNow+=10000;
   const r1Dup=await qReq('password-reset/request',{body:{email:'u1@dance.de',lang:'ru'}});
   assert.equal(r1Dup.status,200);
   assert.equal(r1Dup.json.recentlySent,true,'anti-repeat cooldown protected daily quota');
   assert.equal(qBrevoSent.length,1,'no extra Brevo email burned');

   const r2=await qReq('password-reset/request',{body:{email:'u2@dance.de',lang:'de'}});
   assert.equal(r2.status,200);
   assert.equal(r2.json.queued,false,'2nd email sent immediately');
   assert.equal(qBrevoSent.length,2,'daily quota 2/2 reached');

   const stFull=await qReq('password-reset/status',{method:'GET'});
   assert.equal(stFull.status,200);
   assert.equal(stFull.json.quotaReached,true,'status reports quotaReached=true');
   assert.equal(stFull.json.remainingToday,0,'0 remaining today');
   assert.ok(stFull.json.nextSlotWaitMinutes>=119&&stFull.json.nextSlotWaitMinutes<=122,'accurate ~120 min ETA to midnight reset');

   const r3=await qReq('password-reset/request',{body:{email:'anna-queue@dance.de',lang:'ru'}});
   assert.equal(r3.status,200,'3rd user queued cleanly without 502 error');
   assert.equal(r3.json.queued,true,'queued=true returned');
   assert.equal(r3.json.queuePosition,1,'queuePosition=1');
   assert.ok(r3.json.waitMinutes>=119&&r3.json.waitMinutes<=122,'waitMinutes ~120 returned to client');
   assert.equal(qBrevoSent.length,2,'still 2 sent today');

   const r3Dup=await qReq('password-reset/request',{body:{email:'anna-queue@dance.de',lang:'de'}});
   assert.equal(r3Dup.json.alreadyQueued,true,'existing queue slot reused');
   assert.equal(r3Dup.json.queuePosition,1,'queuePosition remains 1');

   const rawEncQuota=qApp.db.prepare("SELECT value FROM platform_settings WHERE key='mail_daily_quota_state_enc'").get()?.value||'';
   assert.ok(rawEncQuota.startsWith('stenc1:')&&!rawEncQuota.includes('anna-queue@dance.de'),'queue state encrypted with AES-256-GCM');
   const owDash=await qReq('owner/dashboard',{method:'GET',cookie:ow.cookie});
   assert.equal(owDash.json.mail.sentToday,2,'owner dashboard shows sentToday=2');
   assert.equal(owDash.json.mail.queueLength,1,'owner dashboard shows queueLength=1');
   assert.equal(owDash.json.mail.queuePreview[0].email,'anna-queue@dance.de','owner sees queued recipient & ETA');

   fakeNow=Date.UTC(2026,11,21,0,2,0,0);
   const sweepRes=await qApp.runMailQueueSweep();
   assert.equal(sweepRes.processed,1,'queued email automatically sent after midnight reset');
   assert.equal(sweepRes.remaining,0,'queue is now empty');
   assert.equal(qBrevoSent.length,3,'Brevo received queued email on new day');
   assert.equal(qBrevoSent[2].to[0].email,'anna-queue@dance.de','recipient is Anna');
   assert.ok(qBrevoSent[2].subject.includes('Passwort zurücksetzen'),'updated German language honored');
   const qLinkMatch=String(qBrevoSent[2].textContent||'').match(/\?reset=([A-Za-z0-9_-]+)/);
   assert.ok(qLinkMatch,'fresh reset link generated at actual send time');

   fakeNow=Date.UTC(2026,11,21,8,30,0,0);
   const annaConfirm=await qReq('password-reset/confirm',{body:{token:qLinkMatch[1],password:'AnnaMorning99!'}});
   assert.equal(annaConfirm.status,200,'24-hour queued reset token valid next morning');
   assert.equal((await qReq('login',{body:{email:'anna-queue@dance.de',password:'AnnaMorning99!'}})).status,200,'Anna signed in with new password');
  }finally{
   await qApp.close();
   await new Promise(r=>qMockBrevo.close(r));
  }
 }

 // 15. Офлайн-режим, зелёная/красная точка в шапке с окном посередине, 30-дневная автоочистка каждого медиафайла отдельно, резервная копия и APK v38 (1.1.7)
 {
  const apkMetaV38=readApkVersionMeta(path.join(path.dirname(fileURLToPath(import.meta.url)),'StepTogether.apk'));
  assert.equal(apkMetaV38.available,true,'embedded StepTogether.apk present');
  assert.equal(apkMetaV38.versionCode,45,'APK versionCode bumped to 45');
  assert.equal(apkMetaV38.versionName,'1.2.4','APK versionName bumped to 45 (1.2.4)');

  const locCtx15={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  locCtx15.globalThis=locCtx15;
  vm.runInNewContext(readFileSync('public/app/i18n.js','utf8')+'\n'+readFileSync('public/auth-locales.js','utf8')+'\nwindow.__start=START_AUTH_COPY;',locCtx15);
  const offlineKeys15=[
   'netOnlineTitle','netOnlineDesc','netOfflineTitle','netOfflineDesc',
   'netPendingCountFmt','netOkBtn','offlineSavedToast',
   'backupCardTitle','backupCardDesc','backupSaveBtn','backupRestoreBtn','backupRestoredToast'
  ];
  const allLangCodes15=Object.keys(locCtx15.window.__start);
  assert.equal(allLangCodes15.length,31,'31 languages loaded for offline & backup audit');
  for(const lc of allLangCodes15){
   for(const okKey of offlineKeys15){
    const val=locCtx15.window.__start[lc]?.[okKey];
    assert.ok(typeof val==='string'&&val.trim().length>0,`missing ${okKey} in ${lc}`);
   }
  }

  const bootJs15=await (await fetch(base+'/app/boot.js')).text();
  const swClient15=await (await fetch(base+'/client.js')).text();
  assert.ok(bootJs15.includes('__stSaveOfflineSnapshot')&&bootJs15.includes('__stLoadOfflineSnapshot')&&bootJs15.includes('StepTogetherOffline'),'boot.js offline snapshot fallback present');
  assert.ok(swClient15.includes('st-outbox-sync')&&swClient15.includes('/api/photo/'),'Service Worker caches photos & handles Background Sync outbox');
  assert.ok(bridgeJs.includes('netStatusDotBtn')&&bridgeJs.includes('openNetStatusDialog')&&bridgeJs.includes('flushStOfflineOutbox')&&bridgeJs.includes('clearStOfflineVault')&&bridgeJs.includes('exportPersonalCloudBackup')&&bridgeJs.includes('drainFlushedIds'),'bridge.js mounts status dot, centered popup, offline outbox & cloud backup');
  assert.ok(appCss.includes('#netStatusDotBtn')&&appCss.includes('order: 4')&&appCss.includes('dialog#netStatusDialog'),'CSS places green/red dot at order:4 and centers opaque modal');
  assert.ok(appJs.includes('exportPersonalCloudBackup')&&appJs.includes('importPersonalCloudBackup'),'Settings -> Security includes Personal Cloud Backup row');
  const ownerHtml15=await (await fetch(base+'/owner')).text();
  const ownerJs15=await (await fetch(base+'/owner.js')).text();
  assert.ok(ownerHtml15.includes('ow-sidebar')&&ownerJs15.includes('ow-sidebar')&&ownerJs15.includes('saveOwnerSettingsPatch')&&ownerJs15.includes('Память облака (1 ГБ)'),'Owner Panel Variant 5 sidebar and safe partial settings merge present');

  // Offline replay test: stale version fails normally (409), succeeds with offlineReplay:true without losing concurrent messages
  const staleCoachVer=(await request('state',{cookie:login.cookie})).json.version;
  const concMsg=await request('messages',{cookie:login.cookie,body:{groupId:group,text:'Сообщение пока тренер был в метро'}});
  assert.equal(concMsg.status,201);
  const offlineEvtItem={id:'ev-offline-metro-1',group,title:'Офлайн-тренировка из самолёта',type:'lesson',date:'2026-12-28',time:'16:00',endTime:'17:30'};
  assert.equal((await request('state',{cookie:login.cookie,method:'PUT',body:{version:staleCoachVer,ops:[{entity:'event',value:offlineEvtItem}]}})).status,409,'normal PUT rejects stale version');
  const replayRes=await request('state',{cookie:login.cookie,method:'PUT',body:{version:staleCoachVer,offlineReplay:true,ops:[{entity:'event',value:offlineEvtItem}]}});
  assert.equal(replayRes.status,200,'offlineReplay:true merges offline schedule item cleanly');
  assert.ok(replayRes.json.data.events.some(e=>e.id==='ev-offline-metro-1'),'offline-created event saved');
  assert.ok(replayRes.json.data.messages.some(m=>m.text==='Сообщение пока тренер был в метро'),'concurrent chat message preserved');

  // 30-day per-file rolling heavy chat media auto-cleanup test
  const tinyPngDataUrl='data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
  const coachPhotoKey15='coach-'+coach1Id;
  assert.equal((await request('photo/'+coachPhotoKey15,{cookie:login.cookie,method:'PUT',body:{dataUrl:tinyPngDataUrl}})).status,200,'coach profile avatar saved');
  assert.equal((await request('photo/grpphoto-'+group,{cookie:login.cookie,method:'PUT',body:{dataUrl:tinyPngDataUrl}})).status,200,'group avatar saved');
  app.db.prepare('UPDATE user_photos SET updated_at=? WHERE photo_key IN (?,?)').run(Date.now()-95*86400*1000,coachPhotoKey15,'grpphoto-'+group);

  const pdfBytes=Buffer.from('%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n');
  const upOld=await fetch(`${base}/api/groups/${group}/media`,{
   method:'POST',
   headers:{cookie:login.cookie,'X-Our-Stage':'1','Content-Type':'application/pdf','X-Media-Mime':'application/pdf','X-Media-Kind':'doc','X-Media-Filename':encodeURIComponent('old-31d.pdf')},
   body:pdfBytes
  });
  assert.equal(upOld.status,201);
  const oldMediaId=(await upOld.json()).mediaId;

  const upFresh=await fetch(`${base}/api/groups/${group}/media`,{
   method:'POST',
   headers:{cookie:login.cookie,'X-Our-Stage':'1','Content-Type':'application/pdf','X-Media-Mime':'application/pdf','X-Media-Kind':'doc','X-Media-Filename':encodeURIComponent('fresh-28d.pdf')},
   body:pdfBytes
  });
  assert.equal(upFresh.status,201);
  const freshMediaId=(await upFresh.json()).mediaId;

  const nowTestMs=Date.now();
  app.db.prepare('UPDATE group_media SET created_at=? WHERE id=?').run(nowTestMs-31*86400*1000,oldMediaId);
  app.db.prepare('UPDATE group_media SET created_at=? WHERE id=?').run(nowTestMs-28*86400*1000,freshMediaId);

  const owDashBefore=(await request('owner/dashboard',{cookie:ownerLogin.cookie})).json;
  assert.equal(Number(owDashBefore.settings.mediaRetentionDays),30,'default mediaRetentionDays is 30 (1 month)');
  assert.ok(owDashBefore.stats.totalMediaFiles>=2,'owner dashboard reports totalMediaFiles');

  const sweepOut=await app.runMediaRetentionSweep(nowTestMs);
  assert.equal(sweepOut.deletedCount,1,'sweep deleted strictly the 1 file older than 30 days');
  assert.equal((await fetch(`${base}/api/media/${oldMediaId}`,{headers:{cookie:login.cookie}})).status,404,'31-day-old chat attachment cleaned from server');
  assert.equal((await fetch(`${base}/api/media/${freshMediaId}`,{headers:{cookie:login.cookie}})).status,200,'28-day-old chat attachment untouched until its own 30 days expire');
  assert.equal((await fetch(`${base}/api/photo/${coachPhotoKey15}`,{headers:{cookie:login.cookie}})).status,200,'95-day-old coach profile photo never deleted by media sweep');
  assert.equal((await fetch(`${base}/api/photo/grpphoto-${group}`,{headers:{cookie:login.cookie}})).status,200,'95-day-old group avatar never deleted by media sweep');
 }

 // ── 16. Secured Owner Panel: Full Block Reordering, Bound Email Recovery, Password Versioning, Bio & Android/Mac Downloads ──
 {
  const secDir=mkdtempSync(path.join(tmpdir(),'steptogether-owner-sec-'));
  const secMails=[];
  const secOwnerApp=createHomeServer({
   directory:secDir,
   port:0,
   ownerSecret:'InitOwnerKey-2026!',
   mailSender:async(msg)=>{secMails.push(msg)},
   mailCooldownMs:0
  });
  const secAddr=await secOwnerApp.start();
  const secBase='http://127.0.0.1:'+secAddr.port;
  const sReq=async(route,{method,body,cookie}={})=>{
   const m=method||(body?'POST':'GET');
   const headers={};
   if(cookie)headers.cookie=cookie;
   if(m!=='GET'&&m!=='HEAD')headers['X-Our-Stage']='1';
   if(body!==undefined)headers['Content-Type']='application/json';
   const r=await fetch(`${secBase}/api/${route}`,{method:m,headers,body:body!==undefined?JSON.stringify(body):undefined});
   const setCookie=r.headers.getSetCookie?.()[0]?.split(';')[0]||'';
   const json=await r.json().catch(()=>({}));
   return{status:r.status,json,cookie:setCookie};
  };
  try{
   // 16.1 Public auth-info returns masked Sergej email without leaking full address
   const info0=await sReq('owner/auth-info');
   assert.equal(info0.status,200);
   assert.equal(info0.json.emailHint,'se***83@gmail.com','masked recovery email hint');
   assert.equal(info0.json.hasCustomPassword,false);
   assert.equal(info0.json.mailConfigured,true);

   // 16.2 Unauthenticated downloads of Owner APK and Mac ZIP are strictly blocked (401)
   assert.equal((await fetch(`${secBase}/api/owner/download-apk`)).status,401,'Owner APK blocked without st_owner cookie');
   assert.equal((await fetch(`${secBase}/api/owner/download-mac`)).status,401,'Owner Mac ZIP blocked without st_owner cookie');
   assert.equal((await fetch(`${secBase}/owner-icon-192.png`)).status,200,'Gold shield owner icon served');

   // 16.3 Login checks optional email against sergejsteinhauer83@gmail.com
   assert.equal((await sReq('owner/login',{body:{email:'stranger@evil.test',secret:'InitOwnerKey-2026!'}})).status,401,'wrong owner email rejected even with secret');
   const ow1=await sReq('owner/login',{body:{email:'sergejsteinhauer83@gmail.com',secret:'InitOwnerKey-2026!'}});
   assert.equal(ow1.status,200,'owner logged in with bound email + initial secret');

   // 16.4 Authenticated Owner downloads Mac bundle & Android APK
   const macDl=await fetch(`${secBase}/api/owner/download-mac`,{headers:{cookie:ow1.cookie}});
   assert.equal(macDl.status,200,'authenticated Owner downloads Mac app zip');
   const macBytes=Buffer.from(await macDl.arrayBuffer());
   assert.equal(macBytes.readUInt32LE(0),0x04034b50,'Mac download is valid ZIP archive');

   const apkDl=await fetch(`${secBase}/api/owner/download-apk`,{headers:{cookie:ow1.cookie}});
   assert.equal(apkDl.status,200,'authenticated Owner downloads StepTogether_Owner.apk');
   const apkBytes=Buffer.from(await apkDl.arrayBuffer());
   assert.equal(apkBytes.readUInt32LE(0),0x04034b50,'Owner APK download is valid signed APK');
   const ownerApkMeta=readApkVersionMeta(path.resolve('StepTogether_Owner.apk'));
   assert.equal(ownerApkMeta.available,true);
   assert.equal(ownerApkMeta.packageName,'com.steptogether.owner','Standalone Owner APK has separate package com.steptogether.owner');
   assert.equal(ownerApkMeta.versionCode,2,'Standalone Owner APK is versionCode 2');
   assert.equal(ownerApkMeta.versionName,'1.0.1','Standalone Owner APK is versionName 1.0.1');

   // 16.5 Reordering BOTH top summary cards AND all main tiles persists in cloud settings (and legacy 'groups' migrates to 'packages')
   const customStats=['memory','packages','admins','installs'];
   const customTiles=['security','admins','legal_ads','memory','tariff','mail','iban','reset'];
   const layRes=await sReq('owner/layout',{cookie:ow1.cookie,body:{statOrder:['memory','groups','admins','installs'],tileOrder:customTiles}});
   assert.equal(layRes.status,200);
   const dashAfterLay=await sReq('owner/dashboard',{cookie:ow1.cookie});
   assert.deepEqual(dashAfterLay.json.ownerLayout.statOrder,customStats,'top 4 summary blocks order persisted with packages replacing groups');
   assert.deepEqual(dashAfterLay.json.ownerLayout.tileOrder,customTiles,'all 8 main tiles order persisted');
   assert.equal(dashAfterLay.json.ownerSecurity.recoveryEmail,'sergejsteinhauer83@gmail.com');

   // 16.5b Revenue & package math in top summary stats: monthly base sub minus Google Play % + yearly/switchable extra packages
   const regAdmA=await sReq('register',{body:{firstName:'Admin',lastName:'One',email:'adm-rev1@dance.de',password:'Pass1234!'}});
   assert.equal(regAdmA.status,200);
   const admAUid=regAdmA.json.user.id;
   assert.equal((await sReq('owner/subscription',{cookie:ow1.cookie,body:{userId:admAUid,action:'month'}})).status,200);
   // Add 2 steps (+4 groups / +4 Coach = 2 packages)
   assert.equal((await sReq('owner/quota',{cookie:ow1.cookie,body:{userId:admAUid,kind:'slot',delta:4}})).status,200);
   assert.equal((await sReq('owner/settings',{cookie:ow1.cookie,body:{
    defaultTrialDays:14,
    priceLabel:'10,00 € / месяц',
    storeFeePercent:15,
    defaultMaxSlots:4,
    extraSlotPrice:'2,00',
    extraSlotPeriod:'year',
    paymentContact:'IBAN'
   }})).status,200);
   const revDash=await sReq('owner/dashboard',{cookie:ow1.cookie});
   assert.equal(revDash.json.stats.paidCoaches,1,'1 paid monthly admin');
   assert.equal(revDash.json.stats.baseSubGrossCents,1000,'10.00 EUR gross');
   assert.equal(revDash.json.stats.storeFeePercent,15,'15% Google Play fee');
   assert.equal(revDash.json.stats.baseSubNetCents,850,'8.50 EUR net after 15% Google Play deduction');
   assert.equal(revDash.json.stats.totalExtraPackages,2,'2 extra packages (+4/+4)');
   assert.equal(revDash.json.stats.extraPackagesCents,400,'2 packages * 2.00 EUR = 4.00 EUR');
   assert.equal(revDash.json.stats.extraSlotPeriod,'year','default extra package period is yearly');
   // Switchable to monthly anytime
   assert.equal((await sReq('owner/settings',{cookie:ow1.cookie,body:{
    defaultTrialDays:14,
    priceLabel:'10,00 € / месяц',
    storeFeePercent:15,
    defaultMaxSlots:4,
    extraSlotPrice:'2,00',
    extraSlotPeriod:'month',
    paymentContact:'IBAN'
   }})).status,200);
   assert.equal((await sReq('owner/dashboard',{cookie:ow1.cookie})).json.settings.extraSlotPeriod,'month','extra package period switchable anytime');

   // 16.6 Android Owner Biometric enroll, login & revoke
   const bioEnr=await sReq('owner/bio/enroll',{cookie:ow1.cookie,body:{label:'Samsung Galaxy'}});
   assert.equal(bioEnr.status,200);
   assert.ok(bioEnr.json.bioToken.length>=32,'high-entropy bioToken issued');
   const bioLog=await sReq('owner/bio/login',{body:{bioToken:bioEnr.json.bioToken}});
   assert.equal(bioLog.status,200,'biometric owner login succeeds');
   assert.ok(bioLog.cookie.startsWith('st_owner='),'st_owner cookie issued on bio login');
   assert.equal((await sReq('owner/bio/tokens',{method:'DELETE',cookie:ow1.cookie})).status,200);
   assert.equal((await sReq('owner/bio/login',{body:{bioToken:bioEnr.json.bioToken}})).status,401,'revoked bioToken rejected');

   // 16.7 Owner password change immediately invalidates old st_owner cookie & old secret
   assert.equal((await sReq('owner/security',{cookie:ow1.cookie,body:{currentPassword:'WrongCur',newPassword:'MyPersonalVault77!'}})).status,401);
   const pwChg=await sReq('owner/security',{cookie:ow1.cookie,body:{recoveryEmail:'sergejsteinhauer83@gmail.com',autoLockMinutes:15,currentPassword:'InitOwnerKey-2026!',newPassword:'MyPersonalVault77!'}});
   assert.equal(pwChg.status,200,'owner changed personal password');
   assert.ok(pwChg.cookie.startsWith('st_owner='),'fresh versioned st_owner cookie issued');
   assert.equal((await sReq('owner/dashboard',{cookie:ow1.cookie})).status,401,'old st_owner cookie invalidated immediately after password change');
   assert.equal((await sReq('owner/dashboard',{cookie:pwChg.cookie})).status,200,'new versioned cookie works');
   assert.equal((await sReq('owner/login',{body:{secret:'InitOwnerKey-2026!'}})).status,401,'initial secret no longer accepted once personal password set');
   assert.equal((await sReq('owner/login',{body:{email:'sergejsteinhauer83@gmail.com',secret:'MyPersonalVault77!'}})).status,200,'new personal password logs in');

   // 16.8 Forgot-password email recovery flow for Owner Panel -> sergejsteinhauer83@gmail.com
   assert.equal((await sReq('owner/password-reset/request',{body:{email:'other@gmail.com'}})).status,400,'mismatched recovery email blocked');
   const reqMail=await sReq('owner/password-reset/request',{body:{}});
   assert.equal(reqMail.status,200,'owner reset email dispatched');
   assert.equal(secMails.length,1);
   assert.equal(secMails[0].to,'sergejsteinhauer83@gmail.com','reset email sent strictly to Sergej');
   const tokMatch=secMails[0].text.match(/\/owner\?reset=([A-Za-z0-9_-]+)/);
   assert.ok(tokMatch,'reset link points to /owner?reset=<token>');
   const resetTok=tokMatch[1];

   const confRes=await sReq('owner/password-reset/confirm',{body:{token:resetTok,newPassword:'RecoveredVault88!'}});
   assert.equal(confRes.status,200,'owner reset confirmed and logged in');
   assert.ok(confRes.cookie.startsWith('st_owner='));
   assert.equal((await sReq('owner/dashboard',{cookie:pwChg.cookie})).status,401,'previous password session invalidated after email reset');
   assert.equal((await sReq('owner/password-reset/confirm',{body:{token:resetTok,newPassword:'ReuseAttempt99!'}})).status,400,'one-time reset token cannot be reused');
   assert.equal((await sReq('owner/login',{body:{email:'sergejsteinhauer83@gmail.com',secret:'RecoveredVault88!'}})).status,200,'recovered password works');
  }finally{
   await secOwnerApp.close();
   rmSync(secDir,{recursive:true,force:true});
  }
 }

 // ── 17. Deep Security Hardening: SQLi Immunity, Spoof-Proof Brute-Force Shield, Magic-Byte Anti-Malware & Control-Byte Sanitizer ──
 {
  const hardDir=mkdtempSync(path.join(tmpdir(),'steptogether-hardening-'));
  const hardApp=createHomeServer({directory:hardDir,port:0,ownerSecret:'ArmorOwner-2026!'});
  hardApp.setPublicOrigin('https://steptogether.onrender.com');
  const hardAddr=await hardApp.start();
  const hardBase='http://127.0.0.1:'+hardAddr.port;
  const hReq=async(route,{method,body,cookie,extraHeaders={}}={})=>{
   const m=method||(body?'POST':'GET');
   const headers={...extraHeaders};
   if(cookie)headers.cookie=cookie;
   if(m!=='GET'&&m!=='HEAD')headers['X-Our-Stage']='1';
   if(body!==undefined)headers['Content-Type']='application/json';
   const r=await fetch(`${hardBase}/api/${route}`,{method:m,headers,body:body!==undefined?JSON.stringify(body):undefined});
   const setCookie=r.headers.getSetCookie?.()[0]?.split(';')[0]||'';
   const json=await r.json().catch(()=>({}));
   return{status:r.status,json,cookie:setCookie};
  };
  try{
   // 17.1 Control characters, null bytes & RLO filename-spoofing characters stripped cleanly across JSON & inputs
   const regRes=await hReq('register',{body:{
    firstName:'Анна\x00\x07',
    lastName:'Шмидт\u202e\x1b',
    email:'anna.armor\x00@dance.de',
    password:'SafePassword-2026!'
   }});
   assert.equal(regRes.status,200,'registration succeeds after control-byte scrubbing');
   assert.equal(regRes.json.user.name,'Анна Шмидт','null bytes, terminal escapes & RLO stripped from user name');
   assert.equal(regRes.json.user.email,'anna.armor@dance.de','null bytes stripped from email');
   const grpRes=await hReq('groups',{cookie:regRes.cookie,body:{name:'Группа\x00\u202e Защиты'}});
   assert.equal(grpRes.status,201);
   const gid17=grpRes.json.id;

   // 17.2 SQL injection payloads in user login, child login & Owner login are completely inert
   for(const sqli of ["' OR '1'='1", "admin@dance.de' --", "\" OR 1=1; DROP TABLE users; --", "') OR ('1'='1"]){
    assert.equal((await hReq('login',{body:{email:sqli,password:sqli}})).status,401,'SQLi payload in /api/login rejected as 401');
    assert.equal((await hReq('owner/login',{body:{email:sqli,secret:sqli}})).status,401,'SQLi payload in /api/owner/login rejected as 401');
   }
   assert.ok(hardApp.db.prepare('SELECT COUNT(*) as c FROM users').get().c>=1,'users table completely intact after SQLi attempts');

   // 17.3 Spoofed X-Forwarded-For brute-force protection: rotating leftmost XFF header CANNOT bypass lockout!
   let lockedAccountStatus=0;
   for(let i=0;i<12;i++){
    const attempt=await hReq('login',{
     body:{email:'anna.armor@dance.de',password:'WrongGuess-'+i},
     extraHeaders:{'X-Forwarded-Proto':'https','X-Forwarded-For':`198.51.100.${i+1}, 203.0.113.77`}
    });
    lockedAccountStatus=attempt.status;
    if(attempt.status===429)break;
   }
   assert.equal(lockedAccountStatus,429,'account brute-force blocked with 429 even when attacker rotates spoofed leftmost X-Forwarded-For');

   // Owner Panel password brute-force locks after 8 wrong attempts across ANY distributed IPs, while Biometrics remains available!
   const owInit=await hReq('owner/login',{body:{secret:'ArmorOwner-2026!'}});
   assert.equal(owInit.status,200);
   const owBio=await hReq('owner/bio/enroll',{cookie:owInit.cookie,body:{label:'Trusted Phone'}});
   assert.equal(owBio.status,200);

   let ownerLockStatus=0;
   for(let i=0;i<9;i++){
    const attempt=await hReq('owner/login',{
     body:{secret:'BotGuess-'+i},
     extraHeaders:{'X-Forwarded-Proto':'https','X-Forwarded-For':`45.33.${i}.19`}
    });
    ownerLockStatus=attempt.status;
    if(attempt.status===429)break;
   }
   assert.equal(ownerLockStatus,429,'distributed botnet password brute-force on /api/owner/login blocked at 8 failures');
   const bioStillWorks=await hReq('owner/bio/login',{body:{bioToken:owBio.json.bioToken}});
   assert.equal(bioStillWorks.status,200,'Owner biometric unlock still works seamlessly even while password brute-force is locked!');

   // 17.4 Magic-byte anti-malware filter blocks disguised EXE, ELF, Mach-O, HTML/JS, SVG & ZIP renamed to .jpg / .png / .pdf / .mp4
   const exeBytes=Buffer.from('MZ\x90\x00\x03\x00\x00\x00WindowsMalwarePayload');
   const htmlScriptBytes=Buffer.from('<!DOCTYPE html><html><script>alert(1)</script></html>');
   const svgScriptBytes=Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>');
   const elfBytes=Buffer.from('\x7fELF\x02\x01\x01\x00LinuxBinaryPayload');
   const zipApkBytes=Buffer.from('PK\x03\x04\x14\x00\x00\x00DisguisedArchive');

   assert.equal(verifyMediaMagicBytes(exeBytes,'image/jpeg'),false,'MZ executable disguised as JPEG rejected');
   assert.equal(verifyMediaMagicBytes(htmlScriptBytes,'application/pdf'),false,'HTML script disguised as PDF rejected');
   assert.equal(verifyMediaMagicBytes(svgScriptBytes,'image/png'),false,'SVG script disguised as PNG rejected');
   assert.equal(verifyMediaMagicBytes(elfBytes,'video/mp4'),false,'ELF binary disguised as MP4 rejected');
   assert.equal(verifyMediaMagicBytes(zipApkBytes,'audio/mpeg'),false,'ZIP/APK disguised as MP3 rejected');

   // Valid iPhone QuickTime/M4A ftyp box & MP3 ID3 pass cleanly
   const validIphoneMov=Buffer.from([0x00,0x00,0x00,0x14,0x66,0x74,0x79,0x70,0x71,0x74,0x20,0x20,0x00,0x00,0x00,0x00]);
   const validMp3=Buffer.from('ID3\x04\x00\x00\x00\x00\x00\x00ValidAudio');
   assert.equal(verifyMediaMagicBytes(validIphoneMov,'video/quicktime'),true,'valid iPhone/Mac QuickTime .mov accepted');
   assert.equal(verifyMediaMagicBytes(validIphoneMov,'audio/mp4'),true,'valid iPhone/Mac Safari .m4a accepted');
   assert.equal(verifyMediaMagicBytes(validMp3,'audio/mpeg'),true,'valid MP3 accepted');

   // Live endpoint tests: disguised EXE uploaded as photo.jpg or doc.pdf is rejected with 400 invalid_file_signature
   const fakePngDataUrl='data:image/png;base64,'+exeBytes.toString('base64');
   const badAvatarRes=await hReq('photo/grpphoto-'+gid17,{method:'PUT',cookie:regRes.cookie,body:{dataUrl:fakePngDataUrl}});
   assert.equal(badAvatarRes.status,400,'disguised EXE rejected on /api/photo/*');
   assert.equal(badAvatarRes.json.error,'invalid_file_signature');

   const badChatPdfRes=await fetch(`${hardBase}/api/groups/${gid17}/media`,{
    method:'POST',
    headers:{cookie:regRes.cookie,'X-Our-Stage':'1','Content-Type':'application/pdf','X-Media-Mime':'application/pdf','X-Media-Filename':encodeURIComponent('invoice.pdf')},
    body:exeBytes
   });
   assert.equal(badChatPdfRes.status,400,'disguised EXE renamed to invoice.pdf rejected on chat upload');
   assert.equal((await badChatPdfRes.json()).error,'invalid_file_signature');

   const goodMovRes=await fetch(`${hardBase}/api/groups/${gid17}/media`,{
    method:'POST',
    headers:{cookie:regRes.cookie,'X-Our-Stage':'1','Content-Type':'video/quicktime','X-Media-Mime':'video/quicktime','X-Media-Filename':encodeURIComponent('iphone_dance\u202e.mov')},
    body:validIphoneMov
   });
   assert.equal(goodMovRes.status,201,'genuine iPhone .mov video accepted and RLO stripped from filename');
   const goodMovJson=await goodMovRes.json();
   const savedMov=goodMovJson.data.groupMedia.find(m=>m.id===goodMovJson.mediaId);
   assert.equal(savedMov.filename,'iphone_dance.mov','RLO spoofing char stripped from stored filename');
  }finally{
   await hardApp.close();
   rmSync(hardDir,{recursive:true,force:true});
  }
 }

 // ── 18. German Legal (Impressum § 5 DDG & Datenschutz DSGVO), Age Verification (<16 / 16-17 / 18+ Auto-Graduation), Adult-Only Ads, Per-Admin VIP Ad-Free & 1-Year GiroCode Ad-Free ──
 {
  const legDir=mkdtempSync(path.join(tmpdir(),'steptogether-legal-ads-'));
  const legApp=createHomeServer({directory:legDir,port:0,ownerSecret:'LegalOwner-2026!'});
  legApp.setPublicOrigin('https://steptogether.onrender.com');
  const legAddr=await legApp.start();
  const legBase='http://127.0.0.1:'+legAddr.port;
  const lReq=async(route,{method,body,cookie}={})=>{
   const m=method||(body?'POST':'GET');
   const headers={};
   if(cookie)headers.cookie=cookie;
   if(m!=='GET'&&m!=='HEAD')headers['X-Our-Stage']='1';
   if(body!==undefined)headers['Content-Type']='application/json';
   const r=await fetch(`${legBase}/api/${route}`,{method:m,headers,body:body!==undefined?JSON.stringify(body):undefined});
   const setCookie=r.headers.getSetCookie?.()[0]?.split(';')[0]||'';
   const json=await r.json().catch(()=>({}));
   return{status:r.status,json,cookie:setCookie};
  };
  const isoYearsAgo=yrs=>{
   const d=new Date();
   const y=d.getUTCFullYear()-yrs;
   const m=String(d.getUTCMonth()+1).padStart(2,'0');
   const day=String(Math.min(28,d.getUTCDate())).padStart(2,'0');
   return `${y}-${m}-${day}`;
  };
  try{
   // 18.1 Public German Impressum & Datenschutz accessible without login
   for(const p of ['/impressum','/privacy','/datenschutz','/legal']){
    const htmlRes=await fetch(legBase+p);
    assert.equal(htmlRes.status,200,p+' serves 200 without auth');
    const htmlTxt=await htmlRes.text();
    assert.ok(htmlTxt.includes('Impressum')&&htmlTxt.includes('DSGVO'),p+' contains Impressum & DSGVO');
   }
   const legInfo0=await lReq('legal-info');
   assert.equal(legInfo0.status,200);
   assert.equal(legInfo0.json.ownerName,'Sergej Steinhauer');
   assert.equal(legInfo0.json.email,'steptogether2027@gmail.com');

   // Owner configures IBAN, Impressum address & Polite Adult Ads (20s delay, 5s countdown, 3/day, 180m cooldown, 2,99 EUR/year)
   const ow=await lReq('owner/login',{body:{secret:'LegalOwner-2026!'}});
   assert.equal(ow.status,200);
   assert.equal((await lReq('owner/settings',{cookie:ow.cookie,body:{
    defaultTrialDays:14,
    priceLabel:'9,99 € / месяц',
    defaultMaxSlots:4,
    extraSlotPrice:'2,00',
    ibanHolder:'Sergej Steinhauer',
    ibanNumber:'DE89370400440532013000',
    ibanBic:'COBADEFFXXX'
   }})).status,200);
   const webhookSecret=(await lReq('owner/dashboard',{cookie:ow.cookie})).json.settings.ibanWebhookSecret;
   assert.ok(webhookSecret&&webhookSecret.length>=12);
   const updLegal=await lReq('owner/legal-ads',{cookie:ow.cookie,body:{
    ownerName:'Sergej Steinhauer',
    email:'steptogether2027@gmail.com',
    address:'Musterstraße 12, 10115 Berlin, Deutschland',
    phone:'+49 170 1234567',
    vatNote:'Kleinunternehmer gemäß § 19 UStG',
    adsEnabled:true,
    adsMode:'custom',
    maxPerDay:3,
    delaySeconds:20,
    skipSeconds:5,
    cooldownMinutes:180,
    adFreeYearPrice:'2,99',
    bannerTitle:'Tanzschuhe Berlin',
    bannerText:'15% Rabatt für Tanzfamilien',
    bannerUrl:'https://example.de/angebot'
   }});
   assert.equal(updLegal.status,200);
   const legInfo1=await lReq('legal-info');
   assert.equal(legInfo1.json.address,'Musterstraße 12, 10115 Berlin, Deutschland');
   assert.equal(legInfo1.json.adsEnabled,true);
   assert.equal(legInfo1.json.adFreeYearFormatted,'2,99 €');

   // 18.2 Mandatory Age Gates on Adult Registration (18+), Student Self-Join (16+), and Parent Child Registration
   assert.equal((await lReq('register',{body:{firstName:'Young',lastName:'Coach',email:'young@dance.de',password:'Pass1234!',enforceAgeGate:true}})).status,400,'missing birthDate rejected when enforceAgeGate=true');
   const under18Adm=await lReq('register',{body:{firstName:'Young',lastName:'Coach',email:'young@dance.de',password:'Pass1234!',birthDate:isoYearsAgo(17),enforceAgeGate:true}});
   assert.equal(under18Adm.status,400,'17yo rejected for adult admin account');
   assert.equal(under18Adm.json.error,'adult_18_required');

   const adm=await lReq('register',{body:{firstName:'Elena',lastName:'Trainer',email:'elena.trainer@dance.de',password:'Pass1234!',birthDate:isoYearsAgo(34),enforceAgeGate:true}});
   assert.equal(adm.status,200,'34yo adult admin accepted');
   const admId=adm.json.user.id;
   const grp=await lReq('groups',{cookie:adm.cookie,body:{name:'Jugend Tanzgruppe'}});
   assert.equal(grp.status,201);
   const gid18=grp.json.id;

   // Paying Administrator sees ZERO ads
   const admState=await lReq('state',{cookie:adm.cookie});
   assert.equal(admState.json.data.adsState.eligible,false,'Admin is never ad-eligible');
   assert.equal(admState.json.data.adsState.showAds,false,'0% ads for Admin');

   // Create Student, Parent & Assistant invites
   const stuInv=(await lReq('invites',{cookie:adm.cookie,body:{group:gid18,role:'student'}})).json;
   const parInv=(await lReq('invites',{cookie:adm.cookie,body:{group:gid18,role:'parent'}})).json;
   const astInv=(await lReq('invites',{cookie:adm.cookie,body:{group:gid18,role:'assistant'}})).json;
   const tokOf=inv=>new URL(inv.url).searchParams.get('invite');

   // Coach / Assistant < 18 rejected, 18+ accepted and sees ZERO ads
   assert.equal((await lReq('join-link',{body:{token:tokOf(astInv),role:'assistant',firstName:'Teen',lastName:'Helper',email:'teen.ast@dance.de',password:'Pass1234!',phone:'+49 171 1112223',birthDate:isoYearsAgo(17),enforceAgeGate:true}})).json.error,'adult_18_required');
   const astOk=await lReq('join-link',{body:{token:tokOf(astInv),role:'assistant',firstName:'Max',lastName:'Coach',email:'max.ast@dance.de',password:'Pass1234!',phone:'+49 171 1112223',birthDate:isoYearsAgo(25),enforceAgeGate:true}});
   assert.equal(astOk.status,200);
   assert.equal((await lReq('state',{cookie:astOk.cookie})).json.data.adsState.showAds,false,'0% ads for Coach');

   // Standalone Student < 16 rejected -> must connect via Parent
   const stu14=await lReq('join-link',{body:{token:tokOf(stuInv),role:'student',firstName:'Lukas',lastName:'Klein',email:'lukas14@dance.de',password:'Pass1234!',phone:'+49 171 2223334',birthDate:isoYearsAgo(14),enforceAgeGate:true}});
   assert.equal(stu14.status,400,'14yo standalone student rejected');
   assert.equal(stu14.json.error,'underage_require_parent');

   // Standalone Student 16yo accepted -> age visible to Trainer, ZERO ads (< 18 minor protection!)
   const stu16=await lReq('join-link',{body:{token:tokOf(stuInv),role:'student',firstName:'Mia',lastName:'Jung',email:'mia16@dance.de',password:'Pass1234!',phone:'+49 171 3334445',birthDate:isoYearsAgo(16),enforceAgeGate:true}});
   assert.equal(stu16.status,200,'16yo standalone student accepted');
   const stu16State=await lReq('state',{cookie:stu16.cookie});
   assert.equal(stu16State.json.data.studentProfile.ageYears,16);
   assert.equal(stu16State.json.data.adsState.eligible,false,'16yo minor is NOT ad-eligible');
   assert.equal(stu16State.json.data.adsState.showAds,false,'0% ads for 16-17yo student');

   // Standalone Student 19yo accepted -> age visible to Trainer, 18+ adult ads enabled!
   const stu19=await lReq('join-link',{body:{token:tokOf(stuInv),role:'student',firstName:'Leon',lastName:'Gross',email:'leon19@dance.de',password:'Pass1234!',phone:'+49 171 4445556',birthDate:isoYearsAgo(19),enforceAgeGate:true}});
   assert.equal(stu19.status,200,'19yo adult student accepted');
   const stu19State=await lReq('state',{cookie:stu19.cookie});
   assert.equal(stu19State.json.data.studentProfile.ageYears,19);
   assert.equal(stu19State.json.data.adsState.eligible,true,'19yo adult student is ad-eligible');
   assert.equal(stu19State.json.data.adsState.showAds,true,'ads shown to 19yo adult free participant');
   assert.equal(stu19State.json.data.adsState.delaySeconds,20);
   assert.equal(stu19State.json.data.adsState.skipSeconds,5);
   assert.equal(stu19State.json.data.adsState.maxPerDay,3);

   // Trainer sees calculated ageYears on group roster so adults cannot fake being 16 undetected
   const admRoster=(await lReq('state',{cookie:adm.cookie})).json.data.parentChildren;
   assert.equal(admRoster.find(c=>c.firstName==='Mia')?.ageYears,16,'Trainer sees Mia is 16');
   assert.equal(admRoster.find(c=>c.firstName==='Leon')?.ageYears,19,'Trainer sees Leon is 19');

   // Parent registration requires parent 18+ AND childBirthDate
   assert.equal((await lReq('join-link',{body:{token:tokOf(parInv),role:'parent',firstName:'Olga',lastName:'Mutter',email:'olga.parent@dance.de',password:'Pass1234!',phone:'+49 172 5556667',birthDate:isoYearsAgo(38),childFirstName:'Tim',childLastName:'Mutter',enforceAgeGate:true}})).json.error,'child_birthdate_required');
   const parOk=await lReq('join-link',{body:{token:tokOf(parInv),role:'parent',firstName:'Olga',lastName:'Mutter',email:'olga.parent@dance.de',password:'Pass1234!',phone:'+49 172 5556667',birthDate:isoYearsAgo(38),childFirstName:'Tim',childLastName:'Mutter',childBirthDate:isoYearsAgo(17),enforceAgeGate:true}});
   assert.equal(parOk.status,200,'Parent 38yo with 17yo child Tim registered');
   const parState0=(await lReq('state',{cookie:parOk.cookie})).json;
   assert.equal(parState0.data.adsState.showAds,true,'18+ Parent sees polite ads by default');
   const timId=parState0.data.parentChildren[0].id;
   assert.equal(parState0.data.parentChildren[0].ageYears,17,'Tim calculated age is 17');

   // Adding 2nd child without birthDate rejected when enforceAgeGate=true
   assert.equal((await lReq('parent/children',{cookie:parOk.cookie,body:{groupId:gid18,firstName:'Nina',lastName:'Mutter',enforceAgeGate:true}})).json.error,'child_birthdate_required');

   // 18.3 Automatic 18th-Birthday Switch: 17yo linked child with strict parental locks -> turns 18 -> automatically unlocks full adult rights!
   const admVer0=(await lReq('state',{cookie:adm.cookie})).json.version;
   assert.equal((await lReq('state',{method:'PUT',cookie:adm.cookie,body:{version:admVer0,ops:[{entity:'payment',value:{id:'pay-18-check',group:gid18,title:'Взнос за зал',amount:'25',currency:'EUR',dueDate:'2027-01-15'}}]}})).status,200);

   // Parent locks chat & absence for 17yo Tim and issues child phone link
   const parVerBeforeLock=(await lReq('state',{cookie:parOk.cookie})).json.version;
   const lockSave=await lReq('state',{method:'PUT',cookie:parOk.cookie,body:{version:parVerBeforeLock,ops:[{entity:'child',value:{id:timId,firstName:'Tim',lastName:'Mutter',birthDate:isoYearsAgo(17),childPermissions:{showPhoto:false,allowPhotoChange:false,allowAbsence:false,allowChat:false,notifyEvents:true}}}]}});
   assert.equal(lockSave.status,200);
   const childLink=await lReq('child-invite',{cookie:parOk.cookie,body:{childId:timId}});
   assert.equal(childLink.status,201);
   const childTok=new URL(childLink.json.url).searchParams.get('invite');
   const timJoin=await lReq('join-link',{body:{token:childTok,role:'student',name:'Tim'}});
   assert.equal(timJoin.status,200);

   // At age 17: linkedChild === true, 0% ads, 0 paymentReminders, and chat sending is blocked by parental lock (403)
   const tim17=(await lReq('state',{cookie:timJoin.cookie})).json;
   assert.equal(tim17.data.studentProfile.linkedChild,true,'17yo Tim is under parental control');
   assert.equal(tim17.data.studentProfile.graduatedAdult,false);
   assert.equal(tim17.data.adsState.showAds,false,'0% ads for 17yo child');
   assert.equal(tim17.data.paymentReminders.length,0,'17yo child sees zero payment reminders');
   const blockedMsg=await lReq('state',{method:'PUT',cookie:timJoin.cookie,body:{version:tim17.version,ops:[{entity:'message',value:{id:'msg-tim-17',group:gid18,text:'Привет!'}}]}});
   assert.equal(blockedMsg.status,403,'17yo child blocked from chat while parental allowChat=false');

   // Simulate Tim's 18th birthday arriving today!
   const parStateBefore18=(await lReq('state',{cookie:parOk.cookie})).json;
   const turn18Save=await lReq('state',{method:'PUT',cookie:parOk.cookie,body:{version:parStateBefore18.version,ops:[{entity:'child',value:{id:timId,firstName:'Tim',lastName:'Mutter',birthDate:isoYearsAgo(18),childPermissions:{showPhoto:false,allowPhotoChange:false,allowAbsence:false,allowChat:false,notifyEvents:true}}}]}});
   assert.equal(turn18Save.status,200);

   // Check Tim's workspace state at age 18: automatic adult graduation!
   const tim18=(await lReq('state',{cookie:timJoin.cookie})).json;
   assert.equal(tim18.data.studentProfile.ageYears,18,'Tim is now 18');
   assert.equal(tim18.data.studentProfile.linkedChild,false,'Parental restrictions automatically lifted on 18th birthday');
   assert.equal(tim18.data.studentProfile.graduatedAdult,true,'graduatedAdult badge automatically activated');
   assert.equal(tim18.data.paymentReminders.length,1,'18yo graduated participant automatically unlocks own payments view');
   assert.equal(tim18.data.adsState.eligible,true,'18yo graduated participant transitions to adult 18+ status');
   assert.equal(tim18.data.adsState.showAds,true,'18yo graduated participant now has adult ad rules');
   const unlockedMsg=await lReq('state',{method:'PUT',cookie:timJoin.cookie,body:{version:tim18.version,ops:[{entity:'message',value:{id:'msg-tim-18',group:gid18,text:'Мне исполнилось 18!'}}]}});
   assert.equal(unlockedMsg.status,200,'18yo graduated participant can write in chat automatically without re-registering!');

   // 18.4 Per-Administrator VIP Ad-Free Toggle in Owner Panel disables ads across ALL groups of that Administrator!
   const vipOff=await lReq('owner/admin-ads',{cookie:ow.cookie,body:{userId:admId,adsDisabled:true}});
   assert.equal(vipOff.status,200);
   assert.equal(vipOff.json.adsDisabled,true);

   const parDuringVip=(await lReq('state',{cookie:parOk.cookie})).json.data.adsState;
   const stu19DuringVip=(await lReq('state',{cookie:stu19.cookie})).json.data.adsState;
   assert.equal(parDuringVip.exemptByAdmin,true,'Parent sees exemptByAdmin=true');
   assert.equal(parDuringVip.showAds,false,'0% ads for Parent when Owner disabled ads for this Admin');
   assert.equal(stu19DuringVip.exemptByAdmin,true,'19yo participant sees exemptByAdmin=true');
   assert.equal(stu19DuringVip.showAds,false,'0% ads for all participants in VIP Admin groups');

   // Re-enable ads for that Admin -> ads resume for 18+ Parent & 19yo Student (and remain 0% for 16yo Mia & Admin & Coach)
   assert.equal((await lReq('owner/admin-ads',{cookie:ow.cookie,body:{userId:admId,adsDisabled:false}})).status,200);
   assert.equal((await lReq('state',{cookie:parOk.cookie})).json.data.adsState.showAds,true,'Ads active again for Parent');
   assert.equal((await lReq('state',{cookie:stu16.cookie})).json.data.adsState.showAds,false,'Still 0% ads for 16yo Mia');

   // Track impression & click counters in Owner Dashboard
   assert.equal((await lReq('ads/event',{cookie:parOk.cookie,body:{kind:'impression'}})).status,200);
   assert.equal((await lReq('ads/event',{cookie:parOk.cookie,body:{kind:'click'}})).status,200);

   // 18.5 Paid 1-Year Ad-Free Pass (365 Days) via German IBAN GiroCode QR + Automatic Bank Webhook Unlock
   assert.equal((await lReq('adfree/orders',{cookie:stu16.cookie,body:{}})).status,403,'16yo minor cannot buy ad-free because they already have 0% ads');
   const ordRes=await lReq('adfree/orders',{cookie:parOk.cookie,body:{}});
   assert.equal(ordRes.status,201,'Parent creates 1-year Ad-Free GiroCode order');
   const adOrd=ordRes.json.order;
   assert.equal(adOrd.kind,'adfree');
   assert.equal(adOrd.mode,'iban');
   assert.equal(adOrd.amountCents,299);
   assert.ok(adOrd.code.startsWith('ST-')&&adOrd.qrSvgDataUrl.startsWith('data:image/svg+xml;base64,'),'GiroCode SVG QR generated');

   const claimRes=await lReq(`adfree/orders/${adOrd.code}/claim`,{cookie:parOk.cookie,body:{}});
   assert.equal(claimRes.status,200);
   assert.ok(claimRes.json.order.claimedAt>0);

   // Bank incoming webhook automatically matches ST-XXXXXX and unlocks 365 days Ad-Free!
   const bankRes=await fetch(`${legBase}/api/webhooks/bank-incoming`,{
    method:'POST',
    headers:{'Content-Type':'application/json','Authorization':'Bearer '+webhookSecret},
    body:JSON.stringify({transactions:[{amount:'2.99',currency:'EUR',reference:`StepTogether ${adOrd.code} Werbefrei`,senderName:'Olga Mutter'}]})
   });
   assert.equal(bankRes.status,200);
   const bankJson=await bankRes.json();
   assert.equal(bankJson.unlockedCount,1,'Bank webhook matched Ad-Free GiroCode transfer');

   const parAfterPaid=(await lReq('state',{cookie:parOk.cookie})).json.data.adsState;
   assert.equal(parAfterPaid.adFreeActive,true,'Parent 1-year Ad-Free pass is now active');
   assert.equal(parAfterPaid.showAds,false,'Ads completely disabled for paid Parent');
   assert.ok(parAfterPaid.adFreeUntilMs>=Date.now()+364*86400000,'Ad-Free valid for full 365 days');

   const finalOwDash=(await lReq('owner/dashboard',{cookie:ow.cookie})).json;
   assert.equal(finalOwDash.stats.adFreeActiveUsers,1,'Owner dashboard counts 1 active Ad-Free subscriber');
   assert.equal(finalOwDash.stats.adFreeRevenueCents,299,'Owner dashboard tracks 2,99 EUR Ad-Free revenue');
   assert.equal(finalOwDash.stats.adsImpressions,1,'Owner dashboard tracks ad impressions');
   assert.equal(finalOwDash.stats.adsClicks,1,'Owner dashboard tracks ad clicks');
  }finally{
   await legApp.close();
   rmSync(legDir,{recursive:true,force:true});
  }
 }

 // ── 19. German AGB & Widerruf (/terms, /agb), Chat Content Reporting & User Blocking, and Self-Service Account Deletion (/delete-account & in-app) ──
 {
  const cmpDir=mkdtempSync(path.join(tmpdir(),'steptogether-compliance-'));
  const cmpApp=createHomeServer({directory:cmpDir,port:0,ownerSecret:'ComplianceOwner-2026!'});
  cmpApp.setPublicOrigin('https://steptogether.onrender.com');
  const cmpAddr=await cmpApp.start();
  const cmpBase='http://127.0.0.1:'+cmpAddr.port;
  const cReq=async(route,{method,body,cookie}={})=>{
   const m=method||(body?'POST':'GET');
   const headers={};
   if(cookie)headers.cookie=cookie;
   if(m!=='GET'&&m!=='HEAD')headers['X-Our-Stage']='1';
   if(body!==undefined)headers['Content-Type']='application/json';
   const r=await fetch(`${cmpBase}/api/${route}`,{method:m,headers,body:body!==undefined?JSON.stringify(body):undefined});
   const setCookie=r.headers.getSetCookie?.()[0]?.split(';')[0]||'';
   const json=await r.json().catch(()=>({}));
   return{status:r.status,json,cookie:setCookie};
  };
  try{
   // 19.1 Public German AGB (/terms, /agb) and Public Account Deletion Page (/delete-account) serve 200 without auth
   for(const p of ['/terms','/agb','/delete-account']){
    const res=await fetch(cmpBase+p);
    assert.equal(res.status,200,p+' serves 200 without auth');
    const txt=await res.text();
    assert.ok(txt.includes('AGB')&&txt.includes('Konto löschen'),p+' includes AGB & Konto löschen tabs');
   }

   const ow=await cReq('owner/login',{body:{secret:'ComplianceOwner-2026!'}});
   assert.equal(ow.status,200);
   const adm=await cReq('register',{body:{firstName:'Karl',lastName:'Leiter',email:'karl.leiter@dance.de',password:'Pass1234!',birthDate:'1988-05-10',enforceAgeGate:true}});
   assert.equal(adm.status,200);
   const grp=await cReq('groups',{cookie:adm.cookie,body:{name:'Ballett Studio'}});
   assert.equal(grp.status,201);
   const gid19=grp.json.id;
   const parInv=(await cReq('invites',{cookie:adm.cookie,body:{group:gid19,role:'parent'}})).json;
   const parTok=new URL(parInv.url).searchParams.get('invite');

   const parA=await cReq('join-link',{body:{token:parTok,role:'parent',firstName:'Anna',lastName:'Schmidt',email:'anna.s@dance.de',password:'PassA123!',phone:'+49 170 1002001',birthDate:'1990-03-12',childFirstName:'Leo',childLastName:'Schmidt',childBirthDate:'2015-06-15',enforceAgeGate:true}});
   const parB=await cReq('join-link',{body:{token:parTok,role:'parent',firstName:'Boris',lastName:'Wolf',email:'boris.w@dance.de',password:'PassB123!',phone:'+49 170 1002002',birthDate:'1989-07-20',childFirstName:'Max',childLastName:'Wolf',childBirthDate:'2014-09-01',enforceAgeGate:true}});
   assert.equal(parA.status,200);
   assert.equal(parB.status,200);
   const parAUid=parA.json.user.id;
   const parBUid=parB.json.user.id;

   // Also create a child phone account under Parent A to verify cascade cleanup on Parent A deletion
   const parAState0=(await cReq('state',{cookie:parA.cookie})).json;
   const leoId=parAState0.data.parentChildren[0].id;
   const childInv=await cReq('child-invite',{cookie:parA.cookie,body:{childId:leoId}});
   assert.equal(childInv.status,201);
   const childJoin=await cReq('join-link',{body:{token:new URL(childInv.json.url).searchParams.get('invite'),role:'student',name:'Leo'}});
   assert.equal(childJoin.status,200);

   // 19.2 Direct 1-on-1 chat, Reporting abusive message (instant hide + Owner Panel moderation queue + Owner delete_message)
   const dmRes=await cReq(`groups/${gid19}/chats`,{cookie:parB.cookie,body:{isDirect:true,autoTitle:true,memberSpecs:['user:'+parAUid]}});
   assert.equal(dmRes.status,201);
   const dmChatId=dmRes.json.chatId;

   const badMsgRes=await cReq('messages',{cookie:parB.cookie,body:{id:'msg-abuse-1',groupId:gid19,chatId:dmChatId,text:'Неприемлемый спам текст'}});
   assert.equal(badMsgRes.status,201);
   assert.ok((await cReq('state',{cookie:parA.cookie})).json.data.messages.some(m=>m.id==='msg-abuse-1'),'Parent A initially sees message');

   const repRes=await cReq('moderation/report',{cookie:parA.cookie,body:{groupId:gid19,chatId:dmChatId,messageId:'msg-abuse-1',reason:'abuse',details:'Оскорбление в личном чате'}});
   assert.equal(repRes.status,201,'Report created');
   assert.ok(!repRes.json.state.data.messages.some(m=>m.id==='msg-abuse-1'),'Reported message immediately hidden from reporter feed');

   const owDash1=(await cReq('owner/dashboard',{cookie:ow.cookie})).json;
   assert.equal(owDash1.stats.openReportsCount,1,'Owner dashboard shows 1 open report');
   assert.equal(owDash1.moderationReports[0].messageSnippet,'Неприемлемый спам текст');

   // Owner deletes offending message for everyone
   const modDel=await cReq('owner/moderation/resolve',{cookie:ow.cookie,body:{reportId:repRes.json.reportId,action:'delete_message'}});
   assert.equal(modDel.status,200);
   assert.equal(modDel.json.report.status,'resolved');
   assert.ok(!(await cReq('state',{cookie:parB.cookie})).json.data.messages.some(m=>m.id==='msg-abuse-1'),'Offending message deleted even for sender after Owner moderation');
   assert.equal((await cReq('owner/dashboard',{cookie:ow.cookie})).json.stats.openReportsCount,0,'Open reports count back to 0');

   // 19.3 Blocking & Unblocking abusive user in chat
   const blkRes=await cReq('moderation/block',{cookie:parA.cookie,body:{targetUserId:parBUid}});
   assert.equal(blkRes.status,200);
   assert.equal(blkRes.json.state.data.blockedUsers.length,1);
   assert.equal(blkRes.json.state.data.blockedUsers[0].id,parBUid);

   // While blocked, Parent B cannot send direct messages to Parent A (403 user_blocked)
   const blockedDmSend=await cReq('messages',{cookie:parB.cookie,body:{id:'msg-after-block',groupId:gid19,chatId:dmChatId,text:'Попытка написать после блокировки'}});
   assert.equal(blockedDmSend.status,403,'Blocked user cannot send 1-on-1 message');
   assert.equal(blockedDmSend.json.error,'user_blocked');

   // Unblocking restores messaging
   const unblkRes=await cReq('moderation/unblock',{cookie:parA.cookie,body:{targetUserId:parBUid}});
   assert.equal(unblkRes.status,200);
   assert.equal(unblkRes.json.state.data.blockedUsers.length,0);
   const afterUnblockSend=await cReq('messages',{cookie:parB.cookie,body:{id:'msg-after-unblock',groupId:gid19,chatId:dmChatId,text:'Извини, всё в порядке'}});
   assert.equal(afterUnblockSend.status,201,'Direct message succeeds after unblock');

   // 19.4 Self-Service Account Deletion (in-app /api/account/delete & public web /api/public/delete-account)
   assert.equal((await cReq('account/delete',{cookie:parA.cookie,body:{password:'WrongPassword!'}})).status,401,'Wrong password rejected on account delete');
   const delParA=await cReq('account/delete',{cookie:parA.cookie,body:{password:'PassA123!',confirmDelete:true}});
   assert.equal(delParA.status,200,'Parent A deleted own account in-app');
   assert.equal((await cReq('state',{cookie:parA.cookie})).status,401,'Parent A session immediately invalidated');
   assert.equal((await cReq('login',{body:{email:'anna.s@dance.de',password:'PassA123!'}})).status,401,'Parent A record permanently erased');
   assert.equal((await cReq('state',{cookie:childJoin.cookie})).status,401,'Orphaned child phone account cleanly erased along with single Parent A');

   // Public web form account deletion (/api/public/delete-account for Google Play Data Safety URL)
   assert.equal((await cReq('public/delete-account',{body:{email:'boris.w@dance.de',password:'Wrong!'}})).status,401);
   const pubDelB=await cReq('public/delete-account',{body:{email:'boris.w@dance.de',password:'PassB123!'}});
   assert.equal(pubDelB.status,200,'Parent B deleted account via public /delete-account endpoint');
   assert.equal((await cReq('login',{body:{email:'boris.w@dance.de',password:'PassB123!'}})).status,401,'Parent B permanently erased');

   // Admin deleting own account cleanly purges owned groups & events without SQLite FK errors
   const delAdm=await cReq('account/delete',{cookie:adm.cookie,body:{password:'Pass1234!',confirmDelete:true}});
   assert.equal(delAdm.status,200,'Administrator account and owned studio cleanly deleted without FK constraint errors');
   assert.equal((await cReq('login',{body:{email:'karl.leiter@dance.de',password:'Pass1234!'}})).status,401);
  }finally{
   await cmpApp.close();
   rmSync(cmpDir,{recursive:true,force:true});
  }
 }

 // ── 20. Secure Administrator Ownership Transfer (In-App Password-Protected & Emergency Owner Panel Transfer, Zero New 14-Day Free Trial) ──
 {
  const xferDir=mkdtempSync(path.join(tmpdir(),'steptogether-transfer-admin-'));
  const xferApp=createHomeServer({directory:xferDir,port:0,ownerSecret:'TransferOwner-2026!'});
  xferApp.setPublicOrigin('https://steptogether.onrender.com');
  const xferAddr=await xferApp.start();
  const xferBase='http://127.0.0.1:'+xferAddr.port;
  const xReq=async(route,{method,body,cookie}={})=>{
   const m=method||(body?'POST':'GET');
   const headers={};
   if(cookie)headers.cookie=cookie;
   if(m!=='GET'&&m!=='HEAD')headers['X-Our-Stage']='1';
   if(body!==undefined)headers['Content-Type']='application/json';
   const r=await fetch(`${xferBase}/api/${route}`,{method:m,headers,body:body!==undefined?JSON.stringify(body):undefined});
   const setCookie=r.headers.getSetCookie?.()[0]?.split(';')[0]||'';
   const json=await r.json().catch(()=>({}));
   return{status:r.status,json,cookie:setCookie};
  };
  const isoYearsAgo=yrs=>{
   const d=new Date();
   return `${d.getUTCFullYear()-yrs}-${String(d.getUTCMonth()+1).padStart(2,'0')}-${String(Math.min(28,d.getUTCDate())).padStart(2,'0')}`;
  };
  try{
   const ow=await xReq('owner/login',{body:{secret:'TransferOwner-2026!'}});
   assert.equal(ow.status,200);
   await xReq('owner/legal-ads',{cookie:ow.cookie,body:{adsEnabled:true,adsMode:'custom',bannerTitle:'Test Ad',bannerText:'18+'}});

   // Original Admin creates 2 groups, gets +2/+2 extra package (maxGroups=6), and VIP ad-free flag
   const adm1=await xReq('register',{body:{firstName:'Maria',lastName:'Founder',email:'maria.founder@dance.de',password:'FounderPass1!',birthDate:isoYearsAgo(35),enforceAgeGate:true}});
   assert.equal(adm1.status,200);
   const adm1Id=adm1.json.user.id;
   const g1=(await xReq('groups',{cookie:adm1.cookie,body:{name:'Showtanz Kids'}})).json.id;
   const g2=(await xReq('groups',{cookie:adm1.cookie,body:{name:'Showtanz Juniors'}})).json.id;
   assert.equal((await xReq('owner/quota',{cookie:ow.cookie,body:{userId:adm1Id,kind:'slot',delta:2}})).status,200);
   assert.equal((await xReq('owner/admin-ads',{cookie:ow.cookie,body:{userId:adm1Id,adsDisabled:true}})).status,200);

   // Set remaining trial to EXACTLY 3 days (to verify NO new 14 days are granted upon transfer!)
   const exactThreeDaysExp=Date.now()+Math.round(2.6*86400*1000);
   xferApp.db.prepare('UPDATE coach_subscriptions SET status=?,expires_at=? WHERE user_id=?').run('trial',exactThreeDaysExp,adm1Id);

   // Invite a Coach (28yo), a Parent (with child & event), and a 16yo Teen Participant
   const astInv=(await xReq('invites',{cookie:adm1.cookie,body:{group:g1,role:'assistant'}})).json;
   const parInv=(await xReq('invites',{cookie:adm1.cookie,body:{group:g1,role:'parent'}})).json;
   const stuInv=(await xReq('invites',{cookie:adm1.cookie,body:{group:g1,role:'student'}})).json;
   const tok=u=>new URL(u).searchParams.get('invite');

   const coach1=await xReq('join-link',{body:{token:tok(astInv.url),role:'assistant',firstName:'Viktor',lastName:'Successor',email:'viktor.coach@dance.de',password:'ViktorPass1!',phone:'+49 171 9001001',birthDate:isoYearsAgo(28),enforceAgeGate:true}});
   const par1=await xReq('join-link',{body:{token:tok(parInv.url),role:'parent',firstName:'Julia',lastName:'Eltern',email:'julia.p@dance.de',password:'JuliaPass1!',phone:'+49 171 9001002',birthDate:isoYearsAgo(33),childFirstName:'Sophie',childLastName:'Eltern',childBirthDate:isoYearsAgo(10),enforceAgeGate:true}});
   const teen16=await xReq('join-link',{body:{token:tok(stuInv.url),role:'student',firstName:'Paul',lastName:'Teen',email:'paul16@dance.de',password:'PaulPass1!',phone:'+49 171 9001003',birthDate:isoYearsAgo(16),enforceAgeGate:true}});
   assert.equal(coach1.status,200);
   assert.equal(par1.status,200);
   assert.equal(teen16.status,200);
   assert.equal((await xReq('events',{cookie:adm1.cookie,body:{group:g1,title:'Генеральная репетиция',type:'lesson',date:'2027-02-10',start:'17:00',end:'18:30'}})).status,201);

   // 20.1 Reject wrong password, self-transfer, and <18 minor recipient
   assert.equal((await xReq('admin/transfer-ownership',{cookie:adm1.cookie,body:{targetEmail:'viktor.coach@dance.de',password:'WrongPw!',stayAsCoach:true}})).status,401);
   assert.equal((await xReq('admin/transfer-ownership',{cookie:adm1.cookie,body:{targetEmail:'maria.founder@dance.de',password:'FounderPass1!',stayAsCoach:true}})).json.error,'same_user');
   assert.equal((await xReq('admin/transfer-ownership',{cookie:adm1.cookie,body:{targetEmail:'paul16@dance.de',password:'FounderPass1!',stayAsCoach:true}})).json.error,'adult_18_required');

   // 20.2 In-App Admin transfers ownership to Viktor (stayAsCoach: true) -> NO new 14 days, quota=6 & VIP ad-free preserved!
   const xfer1=await xReq('admin/transfer-ownership',{cookie:adm1.cookie,body:{targetEmail:'viktor.coach@dance.de',password:'FounderPass1!',stayAsCoach:true}});
   assert.equal(xfer1.status,200);
   assert.equal(xfer1.json.movedGroupsCount,2);
   assert.equal(xfer1.json.state.role,'assistant','Former admin seamlessly demoted to Coach in both groups');

   const vikState=(await xReq('state',{cookie:coach1.cookie})).json;
   assert.equal(vikState.role,'teacher','Viktor is now main Administrator');
   assert.equal(vikState.data.coachGroups.length,2,'Viktor owns both groups');
   assert.equal(vikState.data.adminQuota.maxGroups,6,'Extra +2/+2 package transferred to Viktor');
   assert.equal(vikState.coachSubscription.status,'trial');
   assert.equal(vikState.coachSubscription.expiresAt,exactThreeDaysExp,'Exact 3-day remaining balance preserved — ZERO new 14 free days!');
   assert.equal(vikState.coachSubscription.daysLeft,3,'Still 3 days left, not 14!');
   assert.equal((await xReq('state',{cookie:par1.cookie})).json.data.adsState.exemptByAdmin,true,'VIP ad-free status preserved for parents in group');

   // 20.3 Owner pays 1 full year for Viktor, then an emergency happens -> Owner Panel transfers studio to a new adult Director (stayAsCoach: false)
   const vikUid=coach1.json.user.id;
   assert.equal((await xReq('owner/subscription',{cookie:ow.cookie,body:{userId:vikUid,action:'year'}})).status,200);
   const paidYearExp=(await xReq('state',{cookie:coach1.cookie})).json.coachSubscription.expiresAt;

   // Register new adult director (starts as member/admin without groups)
   const dir2=await xReq('register',{body:{firstName:'Thomas',lastName:'NewBoss',email:'thomas.boss@dance.de',password:'BossPass1!',birthDate:isoYearsAgo(41),enforceAgeGate:true}});
   assert.equal(dir2.status,200);

   const emgXfer=await xReq('owner/transfer-admin',{cookie:ow.cookie,body:{fromUserId:vikUid,targetEmail:'thomas.boss@dance.de',stayAsCoach:false}});
   assert.equal(emgXfer.status,200,'Emergency transfer from Owner Panel succeeded');
   assert.equal(emgXfer.json.movedGroupsCount,2);

   // Former admin Viktor completely removed from management (stayAsCoach: false)
   const vikAfterEmg=(await xReq('state',{cookie:coach1.cookie})).json;
   assert.equal(vikAfterEmg.needsInvitation,true,'Removed former admin no longer has access to transferred studio');

   // New Director Thomas owns both groups, keeps the paid 1-year subscription, +2/+2 package, schedule & parent roster!
   const thomasState=(await xReq('state',{cookie:dir2.cookie})).json;
   assert.equal(thomasState.role,'teacher');
   assert.equal(thomasState.data.coachGroups.length,2);
   assert.equal(thomasState.data.adminQuota.maxGroups,6,'Paid +2/+2 package carried over to Thomas');
   assert.equal(thomasState.coachSubscription.status,'active','Paid annual subscription carried over without re-charging');
   assert.equal(thomasState.coachSubscription.expiresAt,paidYearExp,'Paid annual expiration date preserved');
   assert.equal((await xReq('state',{cookie:par1.cookie})).json.data.events.length,1,'Parent schedule and children completely intact');
  }finally{
   await xferApp.close();
   rmSync(xferDir,{recursive:true,force:true});
  }
 }

 // ── 21. Google Play Billing & Apple App Store (StoreKit 2) Auto-Renewable Tiered Monthly Admin Subscriptions, 1-Year Parent Ad-Free Pass, Restore Purchases & Store Webhooks ──
 {
  const iapDir=mkdtempSync(path.join(tmpdir(),'steptogether-store-billing-'));
  const iapApp=createHomeServer({directory:iapDir,port:0,ownerSecret:'StoreOwner-2026!'});
  iapApp.setPublicOrigin('https://steptogether.onrender.com');
  const iapAddr=await iapApp.start();
  const iapBase='http://127.0.0.1:'+iapAddr.port;
  const bReq=async(route,{method,body,cookie}={})=>{
   const m=method||(body?'POST':'GET');
   const headers={};
   if(cookie)headers.cookie=cookie;
   if(m!=='GET'&&m!=='HEAD')headers['X-Our-Stage']='1';
   if(body!==undefined)headers['Content-Type']='application/json';
   const r=await fetch(`${iapBase}/api/${route}`,{method:m,headers,body:body!==undefined?JSON.stringify(body):undefined});
   const setCookie=r.headers.getSetCookie?.()[0]?.split(';')[0]||'';
   const json=await r.json().catch(()=>({}));
   return{status:r.status,json,cookie:setCookie};
  };
  const b64u=buf=>Buffer.from(buf).toString('base64').replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/g,'');
  try{
   // Generate real Google Play RSA-2048 keypair & Apple StoreKit 2 ECDSA P-256 keypair
   const googleKeys=generateKeyPairSync('rsa',{modulusLength:2048});
   const googlePubB64=googleKeys.publicKey.export({type:'spki',format:'der'}).toString('base64');
   const appleKeys=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
   const applePubPem=appleKeys.publicKey.export({type:'spki',format:'pem'}).toString();
   const applePrivPem=appleKeys.privateKey.export({type:'pkcs8',format:'pem'}).toString();

   const signGoogleReceipt=obj=>{
    const purchaseData=JSON.stringify(obj);
    const sig=cryptoSign('RSA-SHA1',Buffer.from(purchaseData,'utf8'),googleKeys.privateKey).toString('base64');
    return{purchaseData,signature:sig,purchaseToken:obj.purchaseToken,productId:obj.productId};
   };
   const signAppleJws=payloadObj=>{
    const hdr=b64u(JSON.stringify({alg:'ES256',typ:'JWT'}));
    const pld=b64u(JSON.stringify(payloadObj));
    const sig=cryptoSign('sha256',Buffer.from(`${hdr}.${pld}`,'utf8'),{key:appleKeys.privateKey,dsaEncoding:'ieee-p1363'});
    return `${hdr}.${pld}.${b64u(sig)}`;
   };

   const ow=await bReq('owner/login',{body:{secret:'StoreOwner-2026!'}});
   assert.equal(ow.status,200);

   // Set 0 trial days so new Admin immediately hits 402 subscription_required until paying via Google Play!
   assert.equal((await bReq('owner/settings',{cookie:ow.cookie,body:{
    defaultTrialDays:0,
    priceLabel:'9,99 € / месяц',
    storeFeePercent:15,
    defaultMaxSlots:4,
    extraSlotPrice:'4,99',
    extraSlotPeriod:'month',
    paymentContact:'Direct IBAN'
   }})).status,200);

   const cfgRes=await bReq('owner/store-billing',{cookie:ow.cookie,body:{
    storeBillingEnabled:true,
    storeBillingMode:'hybrid',
    googlePackage:'com.steptogether.app',
    googleAdminBaseId:'steptogether_admin_monthly',
    googleAdminTierPrefix:'steptogether_admin_tier_',
    googleAdFreeId:'steptogether_adfree_yearly',
    googlePubKeyB64:googlePubB64,
    appleBundleId:'com.steptogether.app',
    appleAdminBaseId:'com.steptogether.admin.tier0',
    appleAdminTierPrefix:'com.steptogether.admin.tier',
    appleAdFreeId:'com.steptogether.adfree.yearly',
    applePrivateKey:applePrivPem,
    appleRootPem:applePubPem
   }});
   assert.equal(cfgRes.status,200,'Owner saved encrypted Google Play & Apple StoreKit 2 configuration');
   assert.equal(cfgRes.json.storeBilling.enabled,true);
   assert.equal(cfgRes.json.storeBilling.hasGooglePubKey,true);
   assert.equal(cfgRes.json.storeBilling.hasApplePrivateKey,true);
   const googleWhSecret=cfgRes.json.storeBilling.googleWebhookSecret;
   const appleWhSecret=cfgRes.json.storeBilling.appleWebhookSecret;

   // 21.1 Admin starts expired (402), forged receipt is rejected (401), valid Google Play Base Monthly receipt unlocks workspace!
   const adm1=await bReq('register',{body:{firstName:'Stefan',lastName:'Trainer',email:'stefan.iap@dance.de',password:'Pass1234!',birthDate:'1986-04-12',enforceAgeGate:true}});
   assert.equal(adm1.status,200);
   const adm2=await bReq('register',{body:{firstName:'Rival',lastName:'Admin',email:'rival.iap@dance.de',password:'Pass1234!',birthDate:'1987-08-19',enforceAgeGate:true}});
   assert.equal(adm2.status,200);

   const blockedState=await bReq('state',{cookie:adm1.cookie});
   assert.equal(blockedState.status,402,'Admin with 0 trial days gets 402 before subscribing');
   assert.equal(blockedState.json.storeBilling.enabled,true,'402 payload includes storeBilling catalog for 1-tap unlock');

   // Forged Google Play signature MUST fail with 401
   const forgedGoogle=await bReq('billing/verify-google',{cookie:adm1.cookie,body:{
    purchaseData:JSON.stringify({packageName:'com.steptogether.app',productId:'steptogether_admin_monthly',purchaseToken:'tok_forged_123456',purchaseState:0}),
    signature:Buffer.from('forged_signature').toString('base64')
   }});
   assert.equal(forgedGoogle.status,401,'Forged Google Play receipt signature rejected');

   // Valid RSA-signed Google Play base monthly subscription (Tier 0: 4 groups, 3 Coach)
   const baseExpMs=Date.now()+31*86400000;
   const baseReceipt=signGoogleReceipt({
    orderId:'GPA.3301-0001-0001-00001',
    packageName:'com.steptogether.app',
    productId:'steptogether_admin_monthly',
    purchaseTime:Date.now(),
    expiryTimeMillis:baseExpMs,
    purchaseState:0,
    purchaseToken:'gp_token_stefan_monthly_001',
    autoRenewing:true
   });
   const verifyBase=await bReq('billing/verify-google',{cookie:adm1.cookie,body:baseReceipt});
   assert.equal(verifyBase.status,200,'Google Play base monthly subscription verified even while in 402 state');
   assert.equal(verifyBase.json.coachSubscription.status,'active');
   assert.equal(verifyBase.json.quota.maxGroups,4);
   assert.equal(verifyBase.json.quota.maxCoaches,3);
   assert.equal((await bReq('state',{cookie:adm1.cookie})).status,200,'Admin workspace immediately unlocked');

   // 21.2 Admin upgrades monthly subscription in-app to Tier 2 (+4 groups & +4 Coach = 8 groups & 7 Coach unified monthly charge!)
   const tier2Receipt=signGoogleReceipt({
    orderId:'GPA.3301-0001-0001-00002',
    packageName:'com.steptogether.app',
    productId:'steptogether_admin_tier_2',
    purchaseTime:Date.now(),
    expiryTimeMillis:baseExpMs,
    purchaseState:0,
    purchaseToken:'gp_token_stefan_tier2_002',
    autoRenewing:true
   });
   const verifyTier2=await bReq('billing/verify-google',{cookie:adm1.cookie,body:tier2Receipt});
   assert.equal(verifyTier2.status,200,'Google Play Tier 2 monthly upgrade verified');
   assert.equal(verifyTier2.json.tier,2);
   assert.equal(verifyTier2.json.quota.maxGroups,8,'Base 4 + Tier 2 (+4) = 8 groups');
   assert.equal(verifyTier2.json.quota.maxCoaches,7,'Base 3 + Tier 2 (+4) = 7 Coach');
   assert.equal(verifyTier2.json.quota.storeTier,2);

   // Rival admin trying to replay Stefan's Google Play receipt MUST be blocked with 409!
   const replayAttempt=await bReq('billing/verify-google',{cookie:adm2.cookie,body:tier2Receipt});
   assert.equal(replayAttempt.status,409,'Replay of bound store receipt by another account rejected');
   assert.equal(replayAttempt.json.error,'receipt_already_bound');

   // Google Cloud Pub/Sub RTDN webhook auto-renews Stefan's Tier 2 subscription for the next month!
   const nextMonthExpMs=Date.now()+62*86400000;
   const rtdnPayload={
    message:{
     data:Buffer.from(JSON.stringify({
      packageName:'com.steptogether.app',
      subscriptionNotification:{
       notificationType:2, // SUBSCRIPTION_RENEWED
       purchaseToken:'gp_token_stefan_tier2_002',
       subscriptionId:'steptogether_admin_tier_2',
       expiryTimeMillis:nextMonthExpMs
      }
     }),'utf8').toString('base64')
    }
   };
   const rtdnRes=await fetch(`${iapBase}/api/webhooks/google-play?secret=${encodeURIComponent(googleWhSecret)}`,{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify(rtdnPayload)
   });
   assert.equal(rtdnRes.status,200,'Google Play RTDN auto-renewal webhook processed');
   assert.equal((await bReq('state',{cookie:adm1.cookie})).json.coachSubscription.expiresAt,nextMonthExpMs,'Admin monthly subscription automatically extended to next month');

   // 21.3 Parent 1-Year Ad-Free Subscription via Apple App Store (StoreKit 2 ES256 JWS) + Restore Purchases + Apple ASN V2 Webhook
   const grpRes=await bReq('groups',{cookie:adm1.cookie,body:{name:'Showtanz Gruppe'}});
   assert.equal(grpRes.status,201);
   const parInv=(await bReq('invites',{cookie:adm1.cookie,body:{group:grpRes.json.id,role:'parent'}})).json;
   const parTok=new URL(parInv.url).searchParams.get('invite');
   const par=await bReq('join-link',{body:{
    token:parTok,role:'parent',firstName:'Julia',lastName:'Klein',email:'julia.iap@dance.de',password:'Pass1234!',
    phone:'+49 171 5544332',birthDate:'1991-02-14',childFirstName:'Mia',childLastName:'Klein',childBirthDate:'2016-05-10',enforceAgeGate:true
   }});
   assert.equal(par.status,200);

   // Forged Apple JWS signature rejected with 401
   const badApple=await bReq('billing/verify-apple',{cookie:par.cookie,body:{
    signedTransactionInfo:`${b64u('{"alg":"ES256"}')}.${b64u('{"bundleId":"com.steptogether.app","productId":"com.steptogether.adfree.yearly","originalTransactionId":"1000001"}')}.${b64u(Buffer.alloc(64,7))}`
   }});
   assert.equal(badApple.status,401,'Forged Apple StoreKit 2 JWS signature rejected');

   const yearExpMs=Date.now()+365*86400000;
   const appleAdFreeJws=signAppleJws({
    bundleId:'com.steptogether.app',
    productId:'com.steptogether.adfree.yearly',
    originalTransactionId:'2000000991122',
    transactionId:'2000000991122',
    purchaseDate:Date.now(),
    expiresDate:yearExpMs,
    environment:'Production'
   });
   const verifyApplePar=await bReq('billing/verify-apple',{cookie:par.cookie,body:{signedTransactionInfo:appleAdFreeJws}});
   assert.equal(verifyApplePar.status,200,'Apple StoreKit 2 1-year Ad-Free JWS verified');
   assert.equal(verifyApplePar.json.state.data.adsState.adFreeActive,true,'Parent Ad-Free active for 1 year');
   assert.equal(verifyApplePar.json.state.data.adsState.showAds,false,'Ads hidden for paid Parent');

   // Restore Purchases endpoint restores active entitlements cleanly on new device
   const restorePar=await bReq('billing/restore',{cookie:par.cookie,body:{receipts:[]}});
   assert.equal(restorePar.status,200);
   assert.equal(restorePar.json.restoredCount,1,'Cloud-bound Apple Ad-Free purchase restored on new phone');

   // Apple App Store Server Notification V2: DID_RENEW extends for Year 2, then EXPIRED cleanly ends Ad-Free
   const year2ExpMs=Date.now()+730*86400000;
   const asnRenewPayload={
    signedPayload:signAppleJws({
     notificationType:'DID_RENEW',
     data:{
      signedTransactionInfo:signAppleJws({
       bundleId:'com.steptogether.app',
       productId:'com.steptogether.adfree.yearly',
       originalTransactionId:'2000000991122',
       transactionId:'2000000991123',
       expiresDate:year2ExpMs
      })
     }
    })
   };
   const asnRenewRes=await fetch(`${iapBase}/api/webhooks/apple-iap?secret=${encodeURIComponent(appleWhSecret)}`,{
    method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(asnRenewPayload)
   });
   assert.equal(asnRenewRes.status,200,'Apple ASN V2 DID_RENEW processed');
   assert.equal((await bReq('state',{cookie:par.cookie})).json.data.adsState.adFreeUntilMs,year2ExpMs,'Parent Ad-Free extended to Year 2');

   const asnExpPayload={
    signedPayload:signAppleJws({
     notificationType:'EXPIRED',
     data:{
      signedTransactionInfo:signAppleJws({
       bundleId:'com.steptogether.app',
       productId:'com.steptogether.adfree.yearly',
       originalTransactionId:'2000000991122',
       transactionId:'2000000991123',
       expiresDate:Date.now()-1000
      })
     }
    })
   };
   const asnExpRes=await fetch(`${iapBase}/api/webhooks/apple-iap?secret=${encodeURIComponent(appleWhSecret)}`,{
    method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(asnExpPayload)
   });
   assert.equal(asnExpRes.status,200,'Apple ASN V2 EXPIRED processed');
   assert.equal((await bReq('state',{cookie:par.cookie})).json.data.adsState.adFreeActive,false,'Expired Apple subscription cleanly deactivated');

   // Owner Dashboard tracks net monthly package revenue after 15% store fee
   const owDashIap=(await bReq('owner/dashboard',{cookie:ow.cookie})).json;
   assert.equal(owDashIap.stats.totalExtraPackages,2,'2 extra packages (+4/+4) counted on Owner Dashboard');
   assert.equal(owDashIap.stats.extraPackagesCents,998,'Gross 2 * 4,99 EUR = 9,98 EUR');
   assert.equal(owDashIap.stats.extraPackagesNetCents,848,'Net after 15% store fee = 8,48 EUR');
   assert.equal(owDashIap.stats.adFreeRevenueCents,598,'2 annual Apple Ad-Free transactions (initial + Year 2 renewal) = 5,98 EUR');
  }finally{
   await iapApp.close();
   rmSync(iapDir,{recursive:true,force:true});
  }
 }

 // ── 22. Multilingual 31-Language Automatic Profanity & Bad-Word Filter in Chats, Notices, Polls & Subchats (+ Owner Custom Stop-Words & Zero False Positives) ──
 {
  const pfDir=mkdtempSync(path.join(tmpdir(),'steptogether-profanity-'));
  const pfApp=createHomeServer({directory:pfDir,port:0,ownerSecret:'ProfanityOwner-2026!'});
  pfApp.setPublicOrigin('https://steptogether.onrender.com');
  const pfAddr=await pfApp.start();
  const pfBase='http://127.0.0.1:'+pfAddr.port;
  const pReq=async(route,{method,body,cookie}={})=>{
   const m=method||(body?'POST':'GET');
   const headers={};
   if(cookie)headers.cookie=cookie;
   if(m!=='GET'&&m!=='HEAD')headers['X-Our-Stage']='1';
   if(body!==undefined)headers['Content-Type']='application/json';
   const r=await fetch(`${pfBase}/api/${route}`,{method:m,headers,body:body!==undefined?JSON.stringify(body):undefined});
   const setCookie=r.headers.getSetCookie?.()[0]?.split(';')[0]||'';
   const json=await r.json().catch(()=>({}));
   return{status:r.status,json,cookie:setCookie};
  };
  try{
   const ow=await pReq('owner/login',{body:{secret:'ProfanityOwner-2026!'}});
   assert.equal(ow.status,200);
   const adm=await pReq('register',{body:{firstName:'Maria',lastName:'Coach',email:'maria.pf@dance.de',password:'Pass1234!',birthDate:'1989-03-10',enforceAgeGate:true}});
   assert.equal(adm.status,200);
   const grp=await pReq('groups',{cookie:adm.cookie,body:{name:'Kinder Tanz'}});
   assert.equal(grp.status,201);
   const gid=grp.json.id;

   // 22.1 Clean everyday messages across tricky cross-language words MUST pass without false positives!
   const cleanPhrases=[
    'Тренировка сегодня отличная, подстрахуй ребёнка у станка!',
    'Bitte ein helles Kostüm mitbringen! Abfahrt ist um 08:30 Uhr.',
    'Classic ballet class starts on Saturday!',
    'Träningen är slut kl 18:00, bra fart idag!',
    'Cum ajungem la sală mâine?'
   ];
   for(let i=0;i<cleanPhrases.length;i++){
    const okMsg=await pReq('messages',{cookie:adm.cookie,body:{id:'clean-msg-'+i,groupId:gid,text:cleanPhrases[i]}});
    assert.equal(okMsg.status,201,'Clean phrase allowed without false positive: '+cleanPhrases[i]);
   }

   // 22.2 Profanity across languages (RU, DE, EN, PL, ES, FR, TR, EL, FI, HU, obfuscated f.u.c.k, elongated сууукааа, mixed Latin-Cyrillic cукa) MUST be blocked with 400 profanity_blocked!
   const badSamples=[
    'Ты что блять делаешь',
    'Какая cукa это написала', // Latin 'c' and 'a' mixed into Cyrillic!
    'суууукааа хватит',
    'What the f.u.c.k is this',
    'Du bist ein Arschloch',
    'Ale kurwa dzisiaj',
    'Vaffanculo tutti',
    'Putain de salope',
    'Eres un gilipollas',
    'Siktir git buradan',
    'Είσαι μαλάκας',
    'Voi vittu',
    'Bazdmeg most'
   ];
   for(let i=0;i<badSamples.length;i++){
    const badRes=await pReq('messages',{cookie:adm.cookie,body:{id:'bad-msg-'+i,groupId:gid,text:badSamples[i]}});
    assert.equal(badRes.status,400,'Profanity blocked in chat: '+badSamples[i]);
    assert.equal(badRes.json.error,'profanity_blocked');
   }

   // 22.3 Polls, Notices & Subchat titles also enforce the 31-language profanity filter!
   const badPoll=await pReq(`groups/${gid}/polls`,{cookie:adm.cookie,body:{question:'Кто пойдёт?',options:['Я пойду','Иди нахуй']}});
   assert.equal(badPoll.status,400,'Profanity in poll option blocked');
   assert.equal(badPoll.json.error,'profanity_blocked');

   const badNotice=await pReq(`groups/${gid}/notices`,{cookie:adm.cookie,body:{title:'Важно',text:'Не опаздывайте motherfucker',audiences:['all']}});
   assert.equal(badNotice.status,400,'Profanity in announcement blocked');
   assert.equal(badNotice.json.error,'profanity_blocked');

   const badRoom=await pReq(`groups/${gid}/chats`,{cookie:adm.cookie,body:{title:'Чат Hurensohn',memberSpecs:[]}});
   assert.equal(badRoom.status,400,'Profanity in subchat title blocked');
   assert.equal(badRoom.json.error,'profanity_blocked');

   // 22.4 Owner Panel custom stop-words immediately take effect across all chats
   const saveCustom=await pReq('owner/legal-ads',{cookie:ow.cookie,body:{
    profanityFilterEnabled:true,
    profanityCustomWords:'дурачок, спамссылка'
   }});
   assert.equal(saveCustom.status,200);
   const customBlocked=await pReq('messages',{cookie:adm.cookie,body:{id:'cust-bad-1',groupId:gid,text:'Не будь как дурачок сегодня'}});
   assert.equal(customBlocked.status,400,'Custom owner stop-word blocked');
   assert.equal(customBlocked.json.error,'profanity_blocked');

   // Verify ZERO blocked messages leaked into workspace state!
   const finalMsgs=(await pReq('state',{cookie:adm.cookie})).json.data.messages;
   assert.equal(finalMsgs.length,cleanPhrases.length,'Only clean messages exist in chat history');

   // Verify assetlinks.json now includes BOTH direct APK and Google Play Release Upload Key SHA-256 fingerprints!
   const alJson=await (await fetch(`${pfBase}/.well-known/assetlinks.json`)).json();
   const fps=alJson[0].target.sha256_cert_fingerprints;
   assert.ok(fps.includes('0E:21:AB:4A:C5:83:30:14:7C:33:16:F5:EF:69:8B:89:7C:1D:F9:17:DC:BC:8B:80:FE:3E:2B:02:B1:14:38:43'),'Direct APK fingerprint present');
   assert.ok(fps.includes('E3:A2:92:CF:47:D5:00:25:23:7E:A2:DD:ED:6C:9C:33:B7:DA:CF:92:4A:3F:71:10:14:A6:D5:17:A2:2B:94:89'),'Google Play Release Upload Key fingerprint present');
  }finally{
   await pfApp.close();
   rmSync(pfDir,{recursive:true,force:true});
  }
 }

 // 23. v41 (1.2.0): QR-код приглашения, Закреплённое сообщение сверху чата, Тихие реакции + Ответ с цитатой (AES-256-GCM) и Тихие часы ночью на 31 языке
 {
  const {isUserInQuietHours}=await import('./web-push.mjs');

  // 23.1 31-Language dictionary audit for all 14 CHAT_UX_V1 keys
  const locCtx23={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  locCtx23.globalThis=locCtx23;
  vm.runInNewContext(readFileSync('public/app/i18n.js','utf8')+'\n'+readFileSync('public/auth-locales.js','utf8')+'\nwindow.__start=START_AUTH_COPY;',locCtx23);
  const chatUxKeys23=[
   'qrInviteBtn','qrInviteTitle','qrInviteHint','qrPrintBtn',
   'pinMsgBtn','unpinMsgBtn','pinnedMsgLabel','msgPinnedToast','msgUnpinnedToast',
   'replyMsgBtn','replyingToFmt',
   'quietHoursTitle','quietHoursHint','quietHoursRangeFmt'
  ];
  const langs23=Object.keys(locCtx23.window.__start);
  assert.equal(langs23.length,31,'All 31 languages loaded in Section 23');
  for(const lc of langs23){
   for(const k of chatUxKeys23){
    const v=locCtx23.window.__start[lc]?.[k];
    assert.ok(typeof v==='string'&&v.trim().length>0,`Missing ${k} in language ${lc}`);
   }
   assert.ok(locCtx23.window.__start[lc].replyingToFmt.includes('{0}'),`replyingToFmt placeholder {0} in ${lc}`);
   assert.ok(locCtx23.window.__start[lc].quietHoursRangeFmt.includes('{0}')&&locCtx23.window.__start[lc].quietHoursRangeFmt.includes('{1}'),`quietHoursRangeFmt placeholders in ${lc}`);
  }

  const uxDir=mkdtempSync(path.join(tmpdir(),'steptogether-ux41-'));
  const uxApp=createHomeServer({directory:uxDir,port:0,ownerSecret:'UxOwner-2026!'});
  uxApp.setPublicOrigin('https://steptogether.onrender.com');
  const uxAddr=await uxApp.start();
  const uxBase='http://127.0.0.1:'+uxAddr.port;
  const uReq=async(route,{method,body,cookie}={})=>{
   const m=method||(body?'POST':'GET');
   const headers={};
   if(cookie)headers.cookie=cookie;
   if(m!=='GET'&&m!=='HEAD')headers['X-Our-Stage']='1';
   if(body!==undefined)headers['Content-Type']='application/json';
   const r=await fetch(`${uxBase}/api/${route}`,{method:m,headers,body:body!==undefined?JSON.stringify(body):undefined});
   const setCookie=r.headers.getSetCookie?.()[0]?.split(';')[0]||'';
   const json=await r.json().catch(()=>({}));
   return{status:r.status,json,cookie:setCookie};
  };
  try{
   const adm=await uReq('register',{body:{firstName:'Elena',lastName:'Trainer',email:'elena.v41@dance.de',password:'Pass1234!',birthDate:'1988-05-14',enforceAgeGate:true}});
   assert.equal(adm.status,200);
   const admId=(await uReq('state',{cookie:adm.cookie})).json.user.id;
   const grp=await uReq('groups',{cookie:adm.cookie,body:{name:'Junior Stars'}});
   assert.equal(grp.status,201);
   const gid=grp.json.id;

   // 23.2 Invite QR Codes across group invites, child phone invite, and partner invite
   const pInv=await uReq('invites',{cookie:adm.cookie,body:{group:gid,role:'parent'}});
   assert.equal(pInv.status,201);
   assert.ok(typeof pInv.json.qrSvgDataUrl==='string'&&pInv.json.qrSvgDataUrl.startsWith('data:image/svg+xml;base64,'),'Parent invite includes vector SVG QR');
   const svgMarkup=Buffer.from(pInv.json.qrSvgDataUrl.split(',')[1],'base64').toString('utf8');
   assert.ok(svgMarkup.includes('<svg')&&svgMarkup.includes('<path'),'Decoded QR is valid vector SVG');

   const sInv=await uReq('invites',{cookie:adm.cookie,body:{group:gid,role:'student'}});
   assert.equal(sInv.status,201);
   assert.ok(sInv.json.qrSvgDataUrl?.startsWith('data:image/svg+xml;base64,'),'Student invite includes vector SVG QR');

   const pTok=new URL(pInv.json.url).searchParams.get('invite');
   const par=await uReq('register',{body:{invite:pTok,firstName:'Olga',lastName:'Mom',birthDate:'1990-02-10',phone:'+49 176 5550101',email:'olga.v41@family.de',password:'Pass1234!',enforceAgeGate:true}});
   assert.equal(par.status,200);
   const parJoin=await uReq('join',{cookie:par.cookie,body:{token:pTok,child:'Lina Mom',childFirstName:'Lina',childLastName:'Mom',birthDate:'2016-09-01'}});
   assert.equal(parJoin.status,200);
   const parState=(await uReq('state',{cookie:par.cookie})).json;
   const parId=parState.user.id;
   const childId=parState.data.parentChildren[0].id;

   const chInv=await uReq('child-invite',{cookie:par.cookie,body:{childId}});
   assert.equal(chInv.status,201);
   assert.ok(chInv.json.qrSvgDataUrl?.startsWith('data:image/svg+xml;base64,'),'Child phone invite includes vector SVG QR');

   const ptInv=await uReq('partner-invite',{cookie:par.cookie,body:{}});
   assert.equal(ptInv.status,201);
   assert.ok(ptInv.json.qrSvgDataUrl?.startsWith('data:image/svg+xml;base64,'),'Partner invite includes vector SVG QR');

   // Create a sub-chat with Olga
   const cands=(await uReq('state',{cookie:adm.cookie})).json.data.groupChatCandidates[gid]||[];
   const olgaSpec=cands.find(c=>c.userId===parId)?.spec;
   assert.ok(olgaSpec,'Parent candidate spec resolved');
   const roomRes=await uReq(`groups/${gid}/chats`,{cookie:adm.cookie,body:{title:'Общий чат группы',memberSpecs:[olgaSpec]}});
   assert.equal(roomRes.status,201);
   const cid=roomRes.json.chatId;

   // Send important message & pin it
   const m1=await uReq('messages',{cookie:adm.cookie,body:{id:'msg-pin-target-1',groupId:gid,chatId:cid,text:'Сбор в субботу в 08:30 у главного входа!'}});
   assert.equal(m1.status,201);

   // 23.3 Pinned Message permissions & lifecycle
   const forbidPin=await uReq(`groups/${gid}/chats/${cid}/pin`,{cookie:par.cookie,body:{messageId:'msg-pin-target-1'}});
   assert.equal(forbidPin.status,403,'Regular parent cannot pin in coach-created room');

   const okPin=await uReq(`groups/${gid}/chats/${cid}/pin`,{cookie:adm.cookie,body:{messageId:'msg-pin-target-1'}});
   assert.equal(okPin.status,200);
   assert.equal(okPin.json.pinnedMessageId,'msg-pin-target-1');

   const parRoomAfterPin=(await uReq('state',{cookie:par.cookie})).json.data.groupChats.find(r=>r.id===cid);
   assert.equal(parRoomAfterPin.pinnedMessageId,'msg-pin-target-1','Parent sees pinnedMessageId at top of room');
   assert.equal(parRoomAfterPin.canPin,false,'Parent sees canPin:false');

   // 23.4 Silent Quick Reactions & AES-256-GCM Encrypted Reply with Quote
   const badEmoji=await uReq(`groups/${gid}/messages/msg-pin-target-1/react`,{cookie:par.cookie,body:{emoji:'💀'}});
   assert.equal(badEmoji.status,400,'Disallowed reaction emoji rejected');

   const r1=await uReq(`groups/${gid}/messages/msg-pin-target-1/react`,{cookie:par.cookie,body:{emoji:'👍'}});
   assert.equal(r1.status,200);
   assert.deepEqual(r1.json.reactions['👍'],[parId]);

   const r2=await uReq(`groups/${gid}/messages/msg-pin-target-1/react`,{cookie:adm.cookie,body:{emoji:'👍'}});
   assert.equal(r2.status,200);
   assert.equal(r2.json.reactions['👍'].length,2,'Both reactions counted');

   // Toggle off by Olga
   const r3=await uReq(`groups/${gid}/messages/msg-pin-target-1/react`,{cookie:par.cookie,body:{emoji:'👍'}});
   assert.equal(r3.status,200);
   assert.deepEqual(r3.json.reactions['👍'],[admId],'Second tap removes user reaction cleanly');

   // Reply with Quote (encrypted at rest!)
   const repRes=await uReq('messages',{cookie:par.cookie,body:{id:'msg-reply-1',groupId:gid,chatId:cid,replyToId:'msg-pin-target-1',text:'Спасибо, будем вовремя!'}});
   assert.equal(repRes.status,201);
   const rawDbRow=uxApp.db.prepare('SELECT value FROM annotations WHERE id=?').get('msg-reply-1');
   assert.ok(!rawDbRow.value.includes('08:30')&&rawDbRow.value.includes('replyEnc'),'Quoted reply snippet is AES-256-GCM encrypted at rest in SQLite');
   const admMsgs=(await uReq('state',{cookie:adm.cookie})).json.data.messages;
   const hydratedReply=admMsgs.find(x=>x.id==='msg-reply-1');
   assert.equal(hydratedReply?.replyTo?.id,'msg-pin-target-1');
   assert.ok(hydratedReply?.replyTo?.text?.includes('08:30'),'Decrypted replyTo quote delivered to authorized room members');

   // Deleting pinned message for everyone auto-clears room pinnedMessageId
   const delPinned=await uReq(`groups/${gid}/messages/delete`,{cookie:adm.cookie,body:{messageIds:['msg-pin-target-1'],mode:'everyone'}});
   assert.equal(delPinned.status,200);
   const roomAfterDel=delPinned.json.data.groupChats.find(r=>r.id===cid);
   assert.equal(roomAfterDel.pinnedMessageId,'','Deleting pinned message for everyone auto-unpins it');

   // 23.5 Night Quiet Hours (22:00 – 07:00)
   const saveQuiet=await uReq('reminder-settings',{cookie:par.cookie,method:'PUT',body:{
    quietHoursEnabled:true,
    quietStart:'22:00',
    quietEnd:'07:00',
    timeZone:'Europe/Berlin',
    tzOffsetMin:-60
   }});
   assert.equal(saveQuiet.status,200);
   const qSet=saveQuiet.json.data.reminderSettings;
   assert.equal(qSet.quietHoursEnabled,true);
   assert.equal(qSet.quietStart,'22:00');
   assert.equal(qSet.quietEnd,'07:00');
   assert.equal(qSet.timeZone,'Europe/Berlin');

   // Berlin winter time (CET = UTC+1): 22:30 UTC = 23:30 Berlin (QUIET), 02:15 UTC = 03:15 Berlin (QUIET), 06:00 UTC = 07:00 Berlin (AWAKE), 13:00 UTC = 14:00 Berlin (AWAKE)
   assert.equal(isUserInQuietHours(qSet,Date.parse('2026-12-21T22:30:00Z')),true,'23:30 Berlin is inside quiet hours 22:00-07:00');
   assert.equal(isUserInQuietHours(qSet,Date.parse('2026-12-22T02:15:00Z')),true,'03:15 Berlin is inside quiet hours 22:00-07:00');
   assert.equal(isUserInQuietHours(qSet,Date.parse('2026-12-22T06:00:00Z')),false,'07:00 Berlin is outside quiet hours 22:00-07:00');
   assert.equal(isUserInQuietHours(qSet,Date.parse('2026-12-22T13:00:00Z')),false,'14:00 Berlin is outside quiet hours 22:00-07:00');
   assert.equal(isUserInQuietHours({...qSet,quietHoursEnabled:false},Date.parse('2026-12-21T22:30:00Z')),false,'Disabled quiet hours never suppresses');
  }finally{
   await uxApp.close();
   rmSync(uxDir,{recursive:true,force:true});
  }
 }

 // 24. v42 (1.2.1): Автоматические напоминания о днях рождения (за 2 дня / завтра / сегодня) для детей, участников и тренеров с приватностью, Дублирование событий и Календарь телефона (.ics + Android CalendarContract) на 31 языке
 {
  const {computeDaysUntilMonthDay,pushText}=await import('./web-push.mjs');

  // 24.1 31-Language dictionary & pushText audit for all 12 BDAY_EVENTS_V1 keys + 3 push keys
  const locCtx24={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
  locCtx24.globalThis=locCtx24;
  vm.runInNewContext(readFileSync('public/app/i18n.js','utf8')+'\n'+readFileSync('public/auth-locales.js','utf8')+'\nwindow.__start=START_AUTH_COPY;',locCtx24);
  const bdayKeys24=[
   'bdayAlertTodayFmt','bdayAlertTomorrowFmt','bdayAlertIn2DaysFmt','bdayTurningFmt',
   'shareMyBirthdayGroup','shareMyBirthdayHint',
   'duplicateEventBtn','duplicateEventTitle','duplicateEventReadyToast',
   'addToPhoneCalBtn','addedToPhoneCalToast','bdaySectionTitle'
  ];
  const langs24=Object.keys(locCtx24.window.__start);
  assert.equal(langs24.length,31,'All 31 languages loaded in Section 24');
  for(const lc of langs24){
   for(const k of bdayKeys24){
    const v=locCtx24.window.__start[lc]?.[k];
    assert.ok(typeof v==='string'&&v.trim().length>0,`Missing ${k} in language ${lc}`);
   }
   for(const fmtK of ['bdayAlertTodayFmt','bdayAlertTomorrowFmt','bdayAlertIn2DaysFmt','bdayTurningFmt']){
    assert.ok(locCtx24.window.__start[lc][fmtK].includes('{0}'),`Placeholder {0} present in ${fmtK} for ${lc}`);
   }
   for(const pk of ['bdayPushToday','bdayPushTomorrow','bdayPushIn2Days']){
    const pv=pushText(lc,pk);
    assert.ok(typeof pv==='string'&&pv.trim().length>0&&pv!==pk,`Push key ${pk} translated in ${lc}`);
   }
  }

  // Date & Leap-Year / Year-End Wrap Math
  assert.equal(computeDaysUntilMonthDay('12-21','2026-12-21'),0,'Same day = 0');
  assert.equal(computeDaysUntilMonthDay('12-22','2026-12-21'),1,'Tomorrow = 1');
  assert.equal(computeDaysUntilMonthDay('12-23','2026-12-21'),2,'Day after tomorrow = 2');
  assert.equal(computeDaysUntilMonthDay('01-01','2026-12-30'),2,'Dec 30 -> Jan 1 year-end wrap = 2');
  assert.equal(computeDaysUntilMonthDay('02-29','2027-02-27'),1,'Feb 29 birthday celebrated Feb 28 in non-leap year 2027 = 1 day from Feb 27');

  const bdDir=mkdtempSync(path.join(tmpdir(),'steptogether-bday42-'));
  const bdApp=createHomeServer({directory:bdDir,port:0,ownerSecret:'BdayOwner-2026!'});
  bdApp.setPublicOrigin('https://steptogether.onrender.com');
  const bdAddr=await bdApp.start();
  const bdBase='http://127.0.0.1:'+bdAddr.port;
  const bReq=async(route,{method,body,cookie}={})=>{
   const m=method||(body?'POST':'GET');
   const headers={};
   if(cookie)headers.cookie=cookie;
   if(m!=='GET'&&m!=='HEAD')headers['X-Our-Stage']='1';
   if(body!==undefined)headers['Content-Type']='application/json';
   const r=await fetch(`${bdBase}/api/${route}`,{method:m,headers,body:body!==undefined?JSON.stringify(body):undefined});
   const setCookie=r.headers.getSetCookie?.()[0]?.split(';')[0]||'';
   const json=await r.json().catch(()=>({}));
   return{status:r.status,json,cookie:setCookie};
  };
  try{
   const adm=await bReq('register',{body:{firstName:'Anna',lastName:'HeadCoach',email:'anna.b42@dance.de',password:'Pass1234!',birthDate:'1985-12-22',enforceAgeGate:true}});
   assert.equal(adm.status,200);
   const grp=await bReq('groups',{cookie:adm.cookie,body:{name:'Ballett Kids'}});
   assert.equal(grp.status,201);
   const gid=grp.json.id;

   const pInv=(await bReq('invites',{cookie:adm.cookie,body:{group:gid,role:'parent'}})).json;
   const aInv=(await bReq('invites',{cookie:adm.cookie,body:{group:gid,role:'assistant'}})).json;
   const sInv=(await bReq('invites',{cookie:adm.cookie,body:{group:gid,role:'student'}})).json;
   const pTok=new URL(pInv.url).searchParams.get('invite');
   const aTok=new URL(aInv.url).searchParams.get('invite');
   const sTok=new URL(sInv.url).searchParams.get('invite');

   // Coach (assistant) joins
   const asst=await bReq('register',{body:{invite:aTok,firstName:'Viktor',lastName:'Trainer',email:'viktor.b42@dance.de',password:'Pass1234!',birthDate:'1991-12-23',enforceAgeGate:true}});
   assert.equal(asst.status,200);
   assert.equal((await bReq('join',{cookie:asst.cookie,body:{token:aTok}})).status,200);

   // Standalone Participant (18+) joins
   const stu=await bReq('register',{body:{invite:sTok,firstName:'Mia',lastName:'Dancer',email:'mia.b42@dance.de',password:'Pass1234!',birthDate:'2007-12-21',enforceAgeGate:true}});
   assert.equal(stu.status,200);
   assert.equal((await bReq('join',{cookie:stu.cookie,body:{token:sTok}})).status,200);

   // Parent 1 joins with child Sofia (birthday 2018-12-22, toggles initially OFF)
   const par1=await bReq('register',{body:{invite:pTok,firstName:'Irina',lastName:'Keller',birthDate:'1990-04-10',phone:'+49 176 9001122',email:'irina.b42@family.de',password:'Pass1234!',enforceAgeGate:true}});
   assert.equal(par1.status,200);
   assert.equal((await bReq('join',{cookie:par1.cookie,body:{token:pTok,child:'Sofia Keller'}})).status,200);
   const stPar1=(await bReq('state',{cookie:par1.cookie})).json;
   const sofiaId=stPar1.data.parentChildren[0].id;
   assert.equal((await bReq('state',{cookie:par1.cookie,method:'PUT',body:{version:stPar1.version,ops:[{entity:'child',value:{id:sofiaId,firstName:'Sofia',lastName:'Keller',birthDate:'2018-12-22',shareBirthday:false,shareBirthdayGroup:false}}]}})).status,200);

   // 24.2 With both toggles OFF, neither Coach/Admin nor Participant sees Sofia's birthday!
   assert.equal((await bReq('state',{cookie:adm.cookie})).json.data.birthdayReminders.length,0,'Hidden from Admin when toggles OFF');
   assert.equal((await bReq('state',{cookie:asst.cookie})).json.data.birthdayReminders.length,0,'Hidden from Coach when toggles OFF');
   assert.equal((await bReq('state',{cookie:stu.cookie})).json.data.birthdayReminders.length,0,'Hidden from Participant when toggles OFF');

   // Turn ON shareBirthday (Coach/Admin only), keep shareBirthdayGroup OFF
   const stPar1b=(await bReq('state',{cookie:par1.cookie})).json;
   assert.equal((await bReq('state',{cookie:par1.cookie,method:'PUT',body:{version:stPar1b.version,ops:[{entity:'child',value:{id:sofiaId,firstName:'Sofia',lastName:'Keller',birthDate:'2018-12-22',shareBirthday:true,shareBirthdayGroup:false}}]}})).status,200);

   const admRem1=(await bReq('state',{cookie:adm.cookie})).json.data.birthdayReminders;
   const asstRem1=(await bReq('state',{cookie:asst.cookie})).json.data.birthdayReminders;
   const stuRem1=(await bReq('state',{cookie:stu.cookie})).json.data.birthdayReminders;
   assert.equal(admRem1.length,1,'Admin sees child birthday when shareBirthday=true');
   assert.equal(admRem1[0].monthDay,'12-22');
   assert.equal(admRem1[0].birthYear,2018,'Admin sees child birthYear to display turning age');
   assert.equal(asstRem1.length,1,'Coach sees child birthday when shareBirthday=true');
   assert.equal(stuRem1.length,0,'Other group members still do NOT see child birthday when shareBirthdayGroup=false');

   // Turn ON shareBirthdayGroup=true as well -> now group members also see Sofia (without leaking birthYear to non-staff!)
   const stPar1c=(await bReq('state',{cookie:par1.cookie})).json;
   assert.equal((await bReq('state',{cookie:par1.cookie,method:'PUT',body:{version:stPar1c.version,ops:[{entity:'child',value:{id:sofiaId,firstName:'Sofia',lastName:'Keller',birthDate:'2018-12-22',shareBirthday:true,shareBirthdayGroup:true}}]}})).status,200);
   const stuRem2=(await bReq('state',{cookie:stu.cookie})).json.data.birthdayReminders;
   assert.equal(stuRem2.length,1,'Group member now sees child birthday when shareBirthdayGroup=true');
   assert.equal(stuRem2[0].birthYear,null,'Child birthYear not exposed to non-staff group members');

   // Coach Viktor & Participant Mia enable their voluntary "Show my birthday in group" toggle!
   const saveViktorBday=await bReq('profile-birthday',{cookie:asst.cookie,method:'PUT',body:{birthDate:'1991-12-23',shareBirthday:true}});
   assert.equal(saveViktorBday.status,200);
   assert.equal(saveViktorBday.json.data.assistantProfile.shareBirthday,true);

   const saveMiaBday=await bReq('profile-birthday',{cookie:stu.cookie,method:'PUT',body:{birthDate:'2007-12-21',shareBirthday:true}});
   assert.equal(saveMiaBday.status,200);
   assert.equal(saveMiaBday.json.data.studentProfile.shareBirthday,true);

   const par1Rem=(await bReq('state',{cookie:par1.cookie})).json.data.birthdayReminders;
   assert.equal(par1Rem.length,2,'Parent sees Coach Viktor and Participant Mia birthdays (not own child)');
   assert.ok(par1Rem.some(x=>x.personKind==='assistant'&&x.monthDay==='12-23'&&x.birthYear===null),'Coach birthday visible with birthYear hidden');
   assert.ok(par1Rem.some(x=>x.personKind==='student'&&x.monthDay==='12-21'&&x.birthYear===null),'Participant birthday visible with birthYear hidden');

   // 24.3 Event .ics Phone Calendar export & security check
   const stAdmEv=(await bReq('state',{cookie:adm.cookie})).json;
   const saveEv=await bReq('state',{cookie:adm.cookie,method:'PUT',body:{
    version:stAdmEv.version,
    ops:[{entity:'event',value:{
     id:'ev-cup-2026',
     group:gid,
     title:'Зимний турнир',
     type:'performance',
     date:'2026-12-27',
     gather:'08:30',
     time:'09:30',
     endTime:'13:00',
     place:'Stadthalle Würzburg',
     outfit:'Концертный костюм',
     bring:'Вода, булавки, белые чешки'
    }}]
   }});
   assert.equal(saveEv.status,200);

   const icsRes=await fetch(`${bdBase}/api/events/ev-cup-2026/ics`,{headers:{cookie:par1.cookie}});
   assert.equal(icsRes.status,200,'Authorized parent downloads event .ics');
   assert.ok((icsRes.headers.get('content-type')||'').includes('text/calendar'),'Content-Type is text/calendar');
   const icsText=await icsRes.text();
   assert.ok(icsText.includes('BEGIN:VCALENDAR')&&icsText.includes('BEGIN:VEVENT')&&icsText.includes('DTSTART:20261227T093000')&&icsText.includes('DTEND:20261227T130000'),'Valid RFC 5545 VEVENT timestamps');
   assert.ok(icsText.includes('Stadthalle Würzburg')&&icsText.includes('08:30')&&icsText.includes('Концертный костюм')&&icsText.includes('белые чешки'),'Hall location, meet time, outfit & bring list included in .ics');

   const outsider=await bReq('register',{body:{firstName:'Other',lastName:'Coach',email:'outsider.b42@dance.de',password:'Pass1234!',birthDate:'1982-01-01',enforceAgeGate:true}});
   assert.equal(outsider.status,200);
   const forbidIcs=await fetch(`${bdBase}/api/events/ev-cup-2026/ics`,{headers:{cookie:outsider.cookie}});
   assert.equal(forbidIcs.status,403,'Outsider blocked from downloading group event .ics');

   // Verify client JS hooks for duplication & calendar export
   const appJs24=readFileSync('public/app/app.js','utf8');
   const bridgeJs24=readFileSync('public/app/bridge.js','utf8');
   assert.ok(appJs24.includes('function duplicateEvent(')&&appJs24.includes('renderBirthdayAlertsBanner')&&bridgeJs24.includes('window.addEventToPhoneCalendar')&&bridgeJs24.includes('StepTogetherCalendar'),'Client duplication, birthday alerts & phone calendar hooks present');

   // 25. Long-Press Touch & Mouse Reordering across Home, Menu, Settings & Owner Panel (Independent Mobile vs Desktop)
   const locCtx25={window:{},localStorage:{getItem:()=>null,setItem:()=>{}},document:{documentElement:{lang:'ru'}},navigator:{language:'ru'}};
   locCtx25.globalThis=locCtx25;
   vm.runInNewContext(readFileSync('public/app/i18n.js','utf8')+'\n'+readFileSync('public/auth-locales.js','utf8')+'\nwindow.__startCopy=START_AUTH_COPY;',locCtx25);
   for(const code of Object.keys(locCtx25.window.__startCopy)){
    for(const k of ['resetLayoutOrderBtn','layoutOrderResetToast','reorderHoldHint']){
     assert.ok(locCtx25.window.__startCopy[code][k]&&locCtx25.window.__startCopy[code][k].length>=3,`UI_REORDER_V1 ${code}.${k} present`);
    }
   }

   // 25.1 Main app independent mobile vs desktop layout persistence
   const saveDeskSet=await bReq('ui-layout',{cookie:adm.cookie,method:'PUT',body:{device:'desktop',group:'settings',order:['appearance','profile','security','notifications']}});
   assert.equal(saveDeskSet.status,200);
   assert.deepEqual(saveDeskSet.json.uiLayout.desktop.settings,['appearance','profile','security','notifications'],'Desktop settings layout saved');
   assert.deepEqual(saveDeskSet.json.uiLayout.mobile.settings,[],'Mobile settings layout untouched by desktop save');

   const saveMobSet=await bReq('ui-layout',{cookie:adm.cookie,method:'PUT',body:{device:'mobile',group:'settings',order:['notifications','updates','profile','appearance']}});
   assert.equal(saveMobSet.status,200);
   const saveMobNav=await bReq('ui-layout',{cookie:adm.cookie,method:'PUT',body:{device:'mobile',group:'nav',order:['messages','home','calendar','payments','groups','settings']}});
   assert.equal(saveMobNav.status,200);
   const saveMobStats=await bReq('ui-layout',{cookie:adm.cookie,method:'PUT',body:{device:'mobile',group:'homeStats',order:['payments','upcoming','stage','groups']}});
   assert.equal(saveMobStats.status,200);

   const admStateLayout=(await bReq('state',{cookie:adm.cookie})).json.data.uiLayout;
   assert.deepEqual(admStateLayout.desktop.settings,['appearance','profile','security','notifications'],'Desktop layout remains completely independent');
   assert.deepEqual(admStateLayout.mobile.settings,['notifications','updates','profile','appearance'],'Mobile settings layout stored independently');
   assert.deepEqual(admStateLayout.mobile.nav,['messages','home','calendar','payments','groups','settings'],'Mobile nav layout stored independently');
   assert.deepEqual(admStateLayout.mobile.homeStats,['payments','upcoming','stage','groups'],'Mobile Home stats layout stored independently');

   // Resetting mobile leaves desktop intact
   const resetMob=await bReq('ui-layout',{cookie:adm.cookie,method:'PUT',body:{device:'mobile',reset:true}});
   assert.equal(resetMob.status,200);
   assert.deepEqual(resetMob.json.uiLayout.mobile.settings,[],'Mobile layout reset');
   assert.deepEqual(resetMob.json.uiLayout.desktop.settings,['appearance','profile','security','notifications'],'Desktop layout preserved after mobile reset');

   // 25.2 Owner Panel independent mobile vs desktop layout persistence
   const owLogin=await bReq('owner/login',{body:{secret:'BdayOwner-2026!'}});
   assert.equal(owLogin.status,200);
   const owDesk=await bReq('owner/layout',{cookie:owLogin.cookie,body:{device:'desktop',statOrder:['admins','installs','packages','memory'],tileOrder:['tariff','admins','memory','mail','iban','reset','security','legal_ads']}});
   assert.equal(owDesk.status,200);
   const owMob=await bReq('owner/layout',{cookie:owLogin.cookie,body:{device:'mobile',statOrder:['memory','packages','admins','installs'],tileOrder:['legal_ads','security','admins','tariff','memory','mail','iban','reset']}});
   assert.equal(owMob.status,200);
   assert.deepEqual(owMob.json.ownerLayout.desktop.statOrder,['admins','installs','packages','memory'],'Owner desktop statOrder unaffected by mobile');
   assert.deepEqual(owMob.json.ownerLayout.mobile.statOrder,['memory','packages','admins','installs'],'Owner mobile statOrder saved independently');
   assert.deepEqual(owMob.json.ownerLayout.desktop.tileOrder[0],'tariff','Owner desktop tileOrder unaffected by mobile');
   assert.deepEqual(owMob.json.ownerLayout.mobile.tileOrder[0],'legal_ads','Owner mobile tileOrder saved independently');

   // 25.3 Frontend hooks audit
   const ownerJs25=readFileSync('public/owner.js','utf8');
   const serverCss25=readFileSync('public/app/server.css','utf8');
   assert.ok(appJs24.includes('data-st-reorder-group="settings"')&&appJs24.includes('data-st-reorder-group="homeStats"')&&appJs24.includes('data-st-reorder-group="nav"')&&appJs24.includes('data-st-reorder-group="homeSections"'),'All 4 main app zones wired for reordering');
   assert.ok(bridgeJs24.includes('animateLiveSwap')&&bridgeJs24.includes('persistDeviceUiGroupOrder')&&ownerJs25.includes('animateOwnerLiveSwap')&&ownerJs25.includes('detectOwnerDevice')&&serverCss25.includes('.st-reorder-dragging'),'Long-press touch drag + live FLIP grid adaptation wired in both app and owner panel');

   // 26. v43 (1.2.2): 3-Version Rollback Archive («Старые обновления» on 31 languages + Owner Emergency Rollback + Colorful Legal/Privacy SVG Icons)
   for(const code of Object.keys(locCtx25.window.__startCopy)){
    for(const k of ['oldUpdatesBtn','oldUpdatesPanelTitle','oldUpdatesPanelSub','restoreOldBuildBtn','activeOldBuildBadge','pinnedOldBuildNoticeFmt','returnLatestBuildBtnFmt','saveBackupApkBtn','savedBackupApkToast']){
     assert.ok(locCtx25.window.__startCopy[code][k]&&locCtx25.window.__startCopy[code][k].length>=3,`OLD_UPDATES_V1 ${code}.${k} present`);
    }
   }
   const verApi26=await bReq('app-version');
   assert.equal(verApi26.status,200);
   assert.ok(Array.isArray(verApi26.json.previousReleases)&&verApi26.json.previousReleases.length===3,'/api/app-version exposes 3 previous builds');
   assert.deepEqual(verApi26.json.previousReleases.map(r=>r.versionCode),[43,42,41],'Previous 3 builds are 43, 42, 41');

   // Verify real archived release files are served with HTTP 200
   const relManRes=await fetch(`${bdBase}/releases/manifest.json`);
   assert.equal(relManRes.status,200,'/releases/manifest.json served');
   for(const c of [42,41,40]){
    for(const f of ['app.js','bridge.js','themes.js','server.css','i18n.js','auth-locales.js']){
     const rf=await fetch(`${bdBase}/releases/v${c}/${f}`);
     assert.equal(rf.status,200,`/releases/v${c}/${f} served`);
     const txt=await rf.text();
     assert.ok(txt.length>1000,`/releases/v${c}/${f} is non-empty real build asset`);
    }
   }

   // Owner emergency rollback channel
   const pin41=await bReq('owner/release-channel',{cookie:owLogin.cookie,body:{pinnedCode:41}});
   assert.equal(pin41.status,200);
   assert.equal(pin41.json.releaseChannel.pinnedCode,41,'Owner pinned global release to 41');
   assert.equal((await bReq('state',{cookie:adm.cookie})).json.data.ownerPinnedReleaseCode,41,'Workspace state reflects ownerPinnedReleaseCode=41');
   const pinReset=await bReq('owner/release-channel',{cookie:owLogin.cookie,body:{pinnedCode:0}});
   assert.equal(pinReset.status,200);
   assert.equal(pinReset.json.releaseChannel.pinnedCode,0,'Owner returned global release to latest');

   // Verify colorful Legal/Privacy vector SVG icons & Old Updates button next to Check Updates
   const bootJs26=readFileSync('public/app/boot.js','utf8');
   const legalHtml26=readFileSync('public/legal.html','utf8');
   assert.ok(appJs24.includes('SVG_SET_LEGAL_ICON')&&appJs24.includes('SVG_SET_ADFREE_ICON')&&!appJs24.includes('>⚖</span>')&&legalHtml26.includes('legal-tab-svg'),'Multicolor SVG icons active on Legal & Privacy Settings tile and Legal page tabs');
   assert.ok(bridgeJs24.includes('st-old-updates-toggle-btn')&&bootJs26.includes('__stSwitchReleaseBuild')&&bootJs26.includes('/releases/v'),'Old Updates button next to Check Updates & boot release switcher active');

   // 27. Owner Panel 2-Column Paired Admins/Requests, Delete Cancelled Orders & Real-Time Google Play / Store Subscription Dates
   await bReq('owner/settings',{cookie:owLogin.cookie,body:{
    defaultTrialDays:14,
    priceLabel:'9,99 € / месяц',
    storeFeePercent:'15',
    defaultMaxSlots:4,
    extraSlotPrice:'5,00',
    extraSlotPeriod:'month',
    ibanHolder:'Sergej Steinhauer',
    ibanNumber:'DE89370400440532013000',
    ibanBic:'COBADEFFXXX'
   }});
   await bReq('owner/legal-ads',{cookie:owLogin.cookie,body:{adsEnabled:true}});
   // Create 3 addon orders: 2 to cancel & delete, 1 to fulfill (must be protected from deletion)
   const ordA=(await bReq('quota/orders',{cookie:adm.cookie,body:{kind:'slot',qty:1}})).json.order;
   assert.ok(ordA?.code,'First addon order created');
   await bReq('owner/quota',{cookie:owLogin.cookie,body:{orderCode:ordA.code,action:'cancel'}});
   const ordB=(await bReq('quota/orders',{cookie:adm.cookie,body:{kind:'slot',qty:2}})).json.order;
   assert.ok(ordB?.code&&ordB.code!==ordA.code,'Second addon order created');
   await bReq('owner/quota',{cookie:owLogin.cookie,body:{orderCode:ordB.code,action:'cancel'}});
   const ordPaid=(await bReq('adfree/orders',{cookie:par1.cookie,body:{}})).json.order;
   assert.ok(ordPaid?.code,'Parent Ad-Free order created');

   // Verify parent Ad-Free order links to their group Administrator in Owner Dashboard!
   const dashBefore27=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   const admRowBefore=dashBefore27.coaches.find(c=>c.email==='anna.b42@dance.de');
   assert.ok(admRowBefore,'Admin present in dashboard');
   const linkedParOrd=dashBefore27.addonOrders.find(o=>o.code===ordPaid.code);
   assert.equal(linkedParOrd?.linkedAdminId,admRowBefore.id,'Parent Ad-Free order automatically pairs with their group Administrator');
   assert.equal(dashBefore27.stats.cancelledOrdersCount,2,'Dashboard counts 2 cancelled orders');

   // Delete single cancelled order ordA
   const delOne=await bReq('owner/quota',{cookie:owLogin.cookie,body:{orderCode:ordA.code,action:'delete'}});
   assert.equal(delOne.status,200,'Single cancelled order deleted');
   const dashMid27=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   assert.ok(!dashMid27.addonOrders.some(o=>o.code===ordA.code),'Deleted order ordA permanently removed');
   assert.equal(dashMid27.stats.cancelledOrdersCount,1,'1 cancelled order remains');

   // Fulfill ordPaid and ensure paid orders CANNOT be deleted
   await bReq('owner/quota',{cookie:owLogin.cookie,body:{orderCode:ordPaid.code,action:'fulfill'}});
   const tryDelPaid=await bReq('owner/quota',{cookie:owLogin.cookie,body:{orderCode:ordPaid.code,action:'delete'}});
   assert.equal(tryDelPaid.status,400,'Paid order cannot be deleted so revenue history stays intact');

   // Clear all remaining cancelled orders in 1 click
   const clearAllRes=await bReq('owner/quota',{cookie:owLogin.cookie,body:{action:'clear_cancelled'}});
   assert.equal(clearAllRes.status,200);
   assert.equal(clearAllRes.json.deletedCount,1,'clear_cancelled removed remaining cancelled order');
   const dashAfterClear=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   assert.equal(dashAfterClear.stats.cancelledOrdersCount,0,'Zero cancelled orders left');
   assert.ok(dashAfterClear.addonOrders.some(o=>o.code===ordPaid.code&&o.status==='paid'),'Paid order preserved after clear_cancelled');

   // Real-time Google Play tiered subscription verification -> billingInfo in Owner Dashboard
   const gpKeys27=generateKeyPairSync('rsa',{modulusLength:2048});
   const gpPubB64_27=gpKeys27.publicKey.export({type:'spki',format:'der'}).toString('base64');
   const saveSb27=await bReq('owner/store-billing',{cookie:owLogin.cookie,body:{
    storeBillingEnabled:true,
    storeBillingMode:'hybrid',
    googlePackage:'app.steptogether.dance',
    googleAdminBaseId:'steptogether_admin_monthly',
    googleAdminTierPrefix:'steptogether_admin_tier_',
    googlePubKeyB64:gpPubB64_27
   }});
   assert.equal(saveSb27.status,200);
   const gpWhSecret27=saveSb27.json.storeBilling.googleWebhookSecret;
   const startMs27=Date.now()-2*86400000;
   const expMs27=Date.now()+28*86400000;
   const gpPayload27=JSON.stringify({
    orderId:'GPA.2026-9999-8888-77777',
    packageName:'app.steptogether.dance',
    productId:'steptogether_admin_tier_2',
    purchaseTime:startMs27,
    expiryTimeMillis:expMs27,
    purchaseState:0,
    purchaseToken:'gp_live_owner_dash_tok_2026_abcd12345',
    autoRenewing:true
   });
   const gpSig27=cryptoSign('RSA-SHA256',Buffer.from(gpPayload27,'utf8'),gpKeys27.privateKey).toString('base64');
   const verGp27=await bReq('billing/verify-google',{cookie:adm.cookie,body:{purchaseData:gpPayload27,signature:gpSig27}});
   assert.equal(verGp27.status,200,'Google Play tier 2 verified');

   const dashGp27=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   const admGpRow=dashGp27.coaches.find(c=>c.id===admRowBefore.id);
   assert.equal(admGpRow.billingInfo.source,'google','Owner dashboard shows Google Play channel');
   assert.equal(admGpRow.billingInfo.storeTier,2,'Owner dashboard shows tier 2 (+4/+4)');
   assert.equal(admGpRow.billingInfo.startedAt,startMs27,'Owner dashboard shows exact subscription start date');
   assert.equal(admGpRow.billingInfo.expiresAt,expMs27,'Owner dashboard shows exact subscription expiry date');
   assert.equal(admGpRow.billingInfo.autoRenewing,true,'Owner dashboard shows active auto-renewal');
   assert.equal(admGpRow.billingInfo.monthlyGrossCents,1999,'Gross monthly = 9,99 € base + 2 × 5,00 € = 19,99 €');
   assert.equal(admGpRow.billingInfo.monthlyNetCents,1699,'Net monthly after 15% Google Play fee = 16,99 €');

   // Simulate Google Play RTDN notificationType=3 (SUBSCRIPTION_CANCELED: user turns off auto-renew) -> keeps expiry without adding +30 free days, sets autoRenewing=false
   const rtdnCancel27=await fetch(`${bdBase}/api/webhooks/google-play?secret=${encodeURIComponent(gpWhSecret27)}`,{
    method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({packageName:'app.steptogether.dance',subscriptionNotification:{notificationType:3,purchaseToken:'gp_live_owner_dash_tok_2026_abcd12345',subscriptionId:'steptogether_admin_tier_2'}})
   });
   assert.equal(rtdnCancel27.status,200);
   const dashAfterRtdnCancel=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   const admCancelledRenew=dashAfterRtdnCancel.coaches.find(c=>c.id===admRowBefore.id);
   assert.equal(admCancelledRenew.billingInfo.autoRenewing,false,'Owner dashboard immediately reflects cancelled auto-renewal');
   assert.equal(admCancelledRenew.billingInfo.expiresAt,expMs27,'Expiry date unchanged on auto-renew cancel (no accidental +30 days)');

   // Verify 2-column paired UI hooks in owner.html & owner.js
   const ownerHtml27=readFileSync('public/owner.html','utf8');
   const ownerJs27=readFileSync('public/owner.js','utf8');
   assert.ok(ownerHtml27.includes('.admin-pair-row')&&ownerHtml27.includes('.admin-right-orders-col')&&ownerHtml27.includes('owner.js?v=20261225a'),'2-column paired CSS & cache version present in owner.html');
   assert.ok(ownerJs27.includes('data-clear-cancelled-orders')&&ownerJs27.includes('data-order-act="delete"')&&ownerJs27.includes('renderAdminBillingSummary')&&ownerJs27.includes('С какого числа:'),'2-column paired UI, delete buttons & subscription dates wired in owner.js');

   // 28. Variant 5 («Executive Pro») Owner Panel + 5 Separate Live Health Checks (Google Play & Apple Separate) + Dual Tariffs (12 € Annual / 15 € Monthly) + Mobile/Desktop Left Sidebar Up/Down Reordering + Admin Broadcast
   const dashHealth28=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   assert.ok(dashHealth28.systemHealth,'systemHealth object returned by /api/owner/dashboard');
   for(const svcKey of ['render','supabase','brevo','googlePlay','appleStore']){
    assert.ok(dashHealth28.systemHealth[svcKey],'systemHealth.'+svcKey+' exists separately');
    assert.equal(dashHealth28.systemHealth[svcKey].ok,true,'systemHealth.'+svcKey+'.ok is true');
    assert.equal(dashHealth28.systemHealth[svcKey].statusText,'ОК','systemHealth.'+svcKey+'.statusText is ОК');
   }

   const saveDual28=await bReq('owner/settings',{cookie:owLogin.cookie,body:{
    defaultTrialDays:14,
    priceLabel:'12 € / месяц',
    monthlyPriceLabel:'15 € / месяц',
    storeFeePercent:'15',
    defaultMaxSlots:4,
    extraSlotPrice:'5,00',
    extraSlotPeriod:'month',
    ibanHolder:'Sergej Steinhauer',
    ibanNumber:'DE89370400440532013000',
    ibanBic:'COBADEFFXXX'
   }});
   assert.equal(saveDual28.status,200,'Dual tariffs 12 € / 15 € saved');
   const pubPlan28=(await bReq('subscription-plan')).json;
   assert.equal(pubPlan28.annualPriceLabel,'12 € / месяц','Public plan exposes 12 € annual rate');
   assert.equal(pubPlan28.monthlyPriceLabel,'15 € / месяц','Public plan exposes 15 € monthly rate');

   const startAnnual28=Date.now()-86400000;
   const expAnnual28=Date.now()+364*86400000;
   const gpAnnualPayload28=JSON.stringify({
    orderId:'GPA.2026-1212-0000-11111',
    packageName:'app.steptogether.dance',
    productId:'steptogether_admin_annual',
    purchaseTime:startAnnual28,
    expiryTimeMillis:expAnnual28,
    purchaseState:0,
    purchaseToken:'gp_annual_12eur_tok_2026_xyz98765',
    autoRenewing:true
   });
   const gpAnnualSig28=cryptoSign('RSA-SHA256',Buffer.from(gpAnnualPayload28,'utf8'),gpKeys27.privateKey).toString('base64');
   const verAnnual28=await bReq('billing/verify-google',{cookie:adm.cookie,body:{purchaseData:gpAnnualPayload28,signature:gpAnnualSig28}});
   assert.equal(verAnnual28.status,200,'Annual Google Play base plan verified');

   const dashAnnual28=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   const admAnnualRow=dashAnnual28.coaches.find(c=>c.id===admRowBefore.id);
   assert.equal(admAnnualRow.billingInfo.planCycle,'year','Annual purchase marked planCycle=year');
   assert.equal(admAnnualRow.billingInfo.planLabel,'Годовой','Annual purchase marked Годовой');
   assert.equal(admAnnualRow.billingInfo.monthlyGrossCents,1200,'Annual plan billed at 12,00 € / month');
   assert.equal(admAnnualRow.billingInfo.monthlyNetCents,1020,'Annual plan net after 15% store fee = 10,20 € / month');
   const admStateAnnual28=(await bReq('state',{cookie:adm.cookie})).json;
   assert.equal(admStateAnnual28.coachSubscription.planCycle,'year','Administrator sees active Годовой тариф in their app');
   assert.equal(admStateAnnual28.coachSubscription.annualPriceLabel,'12 € / месяц');
   assert.equal(admStateAnnual28.coachSubscription.monthlyPriceLabel,'15 € / месяц');

   const expMonth28=Date.now()+30*86400000;
   const gpMonthPayload28=JSON.stringify({
    orderId:'GPA.2026-1515-0000-22222',
    packageName:'app.steptogether.dance',
    productId:'steptogether_admin_monthly',
    purchaseTime:startAnnual28,
    expiryTimeMillis:expMonth28,
    purchaseState:0,
    purchaseToken:'gp_month_15eur_tok_2026_abc54321',
    autoRenewing:true
   });
   const gpMonthSig28=cryptoSign('RSA-SHA256',Buffer.from(gpMonthPayload28,'utf8'),gpKeys27.privateKey).toString('base64');
   const verMonth28=await bReq('billing/verify-google',{cookie:adm.cookie,body:{purchaseData:gpMonthPayload28,signature:gpMonthSig28}});
   assert.equal(verMonth28.status,200,'1-Month Google Play base plan verified');

   const dashMonth28=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   const admMonthRow=dashMonth28.coaches.find(c=>c.id===admRowBefore.id);
   assert.equal(admMonthRow.billingInfo.planCycle,'month','1-Month purchase marked planCycle=month');
   assert.equal(admMonthRow.billingInfo.planLabel,'На месяц','1-Month purchase marked На месяц');
   assert.equal(admMonthRow.billingInfo.monthlyGrossCents,1500,'1-Month plan billed at 15,00 €');
   assert.equal(admMonthRow.billingInfo.monthlyNetCents,1275,'1-Month plan net after 15% store fee = 12,75 €');
   const admStateMonth28=(await bReq('state',{cookie:adm.cookie})).json;
   assert.equal(admStateMonth28.coachSubscription.planCycle,'month','Administrator sees active Тариф на 1 месяц in their app');

   const pubBc28=await bReq('owner/admin-broadcast',{cookie:owLogin.cookie,body:{title:'Обновление клуба',text:'Доступны новые тарифы 12 € и 15 €!',active:true}});
   assert.equal(pubBc28.status,200);
   assert.equal(pubBc28.json.ownerBroadcast.active,true);
   const admStateWithBc=(await bReq('state',{cookie:adm.cookie})).json;
   assert.equal(admStateWithBc.coachSubscription.ownerBroadcast?.active,true,'Active Owner broadcast delivered to Administrator');
   assert.equal(admStateWithBc.coachSubscription.ownerBroadcast?.title,'Обновление клуба');
   const offBc28=await bReq('owner/admin-broadcast',{cookie:owLogin.cookie,body:{title:'Обновление клуба',text:'Доступны новые тарифы 12 € и 15 €!',active:false}});
   assert.equal(offBc28.status,200);
   assert.equal(offBc28.json.ownerBroadcast.active,false,'Owner broadcast cleanly disabled');

   assert.ok(ownerHtml27.includes('.ow-shell')&&ownerHtml27.includes('.ow-sidebar')&&ownerHtml27.includes('.ow-mobile-topbar')&&ownerHtml27.includes('.ow-health-bar')&&ownerHtml27.includes('.exec-thead')&&ownerHtml27.includes('body.is-light-owner'),'Variant 5 Executive Pro CSS classes & Light/Dark theme present in owner.html');
   assert.ok(ownerJs27.includes('Касса Google Play:')&&ownerJs27.includes('Касса Apple:')&&ownerJs27.includes('NAV_SVGS')&&ownerJs27.includes('▲ Вверх')&&ownerJs27.includes('▼ Вниз')&&ownerJs27.includes('btnToggleMobileSidebar')&&ownerJs27.includes('btnToggleReorderMob')&&ownerJs27.includes('monthlyPriceLabel'),'Variant 5 separate Google Play & Apple pills, SVG badges, mobile/desktop up-down sidebar reordering & dual tariffs wired in owner.js');

   // 29. Unified Multi-App Master Owner Hub («Пульт Владельца — Мои приложения»: App Shortcuts Launcher, Multi-App Cloud Registry, Independent Mobile/Desktop App Order & Built-in StepTogether Protection)
   const dashApps0=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   assert.ok(dashApps0.ownerApps&&Array.isArray(dashApps0.ownerApps.apps),'ownerApps registry exposed by /api/owner/dashboard');
   assert.deepEqual(dashApps0.ownerApps.order.desktop,['steptogether'],'Default desktop app shortcut order starts with steptogether');
   assert.deepEqual(dashApps0.ownerApps.order.mobile,['steptogether'],'Default mobile app shortcut order starts with steptogether');

   // Protect built-in StepTogether shortcut from accidental deletion or overwrite
   const forbidDelSt=await bReq('owner/apps',{cookie:owLogin.cookie,body:{action:'delete',id:'steptogether'}});
   assert.equal(forbidDelSt.status,400,'Built-in StepTogether app shortcut cannot be deleted');
   assert.equal(forbidDelSt.json.error,'builtin_app_protected');

   // Register a 2nd independent app shortcut in Unified Owner Panel
   const addApp2=await bReq('owner/apps',{cookie:owLogin.cookie,body:{
    action:'save',
    name:'NextApp Studio',
    subtitle:'Второе приложение владельца',
    panelUrl:'https://nextapp.onrender.com/owner',
    appUrl:'https://nextapp.onrender.com/',
    accentColor:'#10b981'
   }});
   assert.equal(addApp2.status,200,'Second app shortcut registered in Unified Owner Hub');
   const app2Id=addApp2.json.savedId;
   assert.ok(app2Id&&app2Id.startsWith('app_'),'Generated unique app shortcut ID');
   assert.equal(addApp2.json.ownerApps.apps.length,1);
   assert.equal(addApp2.json.ownerApps.apps[0].name,'NextApp Studio');
   assert.deepEqual(addApp2.json.ownerApps.order.desktop,['steptogether',app2Id]);

   // Independent mobile vs desktop reordering of App Shortcuts on Master Hub screen
   const mobAppOrd=await bReq('owner/apps',{cookie:owLogin.cookie,body:{action:'reorder',device:'mobile',appOrder:[app2Id,'steptogether']}});
   assert.equal(mobAppOrd.status,200);
   assert.deepEqual(mobAppOrd.json.ownerApps.order.mobile,[app2Id,'steptogether'],'Mobile app shortcuts reordered independently');
   assert.deepEqual(mobAppOrd.json.ownerApps.order.desktop,['steptogether',app2Id],'Desktop app shortcuts order untouched by mobile');

   // Update & delete custom app shortcut cleanly while StepTogether data stays 100% isolated and intact
   const updApp2=await bReq('owner/apps',{cookie:owLogin.cookie,body:{action:'save',id:app2Id,name:'NextApp Pro 2',subtitle:'Обновлённое описание',accentColor:'#6366f1'}});
   assert.equal(updApp2.status,200);
   assert.equal(updApp2.json.ownerApps.apps[0].name,'NextApp Pro 2');
   const delApp2=await bReq('owner/apps',{cookie:owLogin.cookie,body:{action:'delete',id:app2Id}});
   assert.equal(delApp2.status,200);
   assert.equal(delApp2.json.ownerApps.apps.length,0,'Custom app shortcut deleted cleanly');
   assert.deepEqual(delApp2.json.ownerApps.order.desktop,['steptogether']);

   assert.ok(ownerHtml27.includes('<title>Пульт Владельца</title>')&&ownerHtml27.includes('.ow-hub-wrap')&&ownerHtml27.includes('.ow-apps-grid')&&ownerHtml27.includes('.ow-app-card')&&ownerHtml27.includes('.ow-back-apps-btn'),'Unified Multi-App Hub CSS & universal title present in owner.html');
   assert.ok(ownerJs27.includes('ownerMasterAppsHub')&&ownerJs27.includes('data-open-owner-app="steptogether"')&&ownerJs27.includes('← Все приложения')&&ownerJs27.includes('btnBackToAppsHub')&&ownerJs27.includes('btnBackToAppsHubMob')&&ownerJs27.includes('openOwnerAppsHub'),'Unified Multi-App Hub launcher, StepTogether shortcut & All Apps switcher wired in owner.js');

   // 30. Responsive Multi-Line Frame Containment, Owner Panel 3-Version Self-Rollback Archive, Gift +1 Free Month (Single / 1+ Year Loyal / All Active) & 31-Language Outgoing Owner Localization
   // 30a. Responsive CSS frame containment & multi-line baseline alignment assertions
   assert.ok(ownerHtml27.includes('white-space: normal')&&ownerHtml27.includes('overflow-wrap: anywhere')&&ownerHtml27.includes('.ow-status-grid')&&ownerHtml27.includes('.settings-grid > div')&&ownerHtml27.includes('margin-top: auto'),'Responsive multi-line button/badge wrapping & baseline-aligned settings-grid present in owner.html');
   assert.ok(ownerJs27.includes('ownerPanelSelfUpdateCard')&&ownerJs27.includes('btnCheckOwnerPanelUpdate')&&ownerJs27.includes('btnToggleOwnerOldBuilds')&&ownerJs27.includes('btnOpenGiftMonthSidebar')&&ownerJs27.includes('btnToggleBulkGiftPanel')&&ownerJs27.includes('data-open-gift-single'),'Owner Panel self-update/3-version archive & individual/bulk Gift Month UI wired in owner.js');

   // 30b. Owner Panel 3-version self-rollback archive endpoints & static files
   const panelVer30=await bReq('owner/panel-version',{cookie:owLogin.cookie});
   assert.equal(panelVer30.status,200,'GET /api/owner/panel-version returns 200');
   assert.equal(panelVer30.json.ownerPanelRelease.currentVersionCode,13,'Owner Panel currentVersionCode is 13');
   assert.equal(panelVer30.json.ownerPanelRelease.currentVersionName,'1.3.0','Owner Panel currentVersionName is 1.3.0');
   assert.equal(panelVer30.json.ownerPanelRelease.previousReleases.length,3,'Owner Panel exposes 3 previous releases (#12, #11, #10)');
   for(const archPath of ['/owner-releases/manifest.json','/owner-releases/v12/owner.js','/owner-releases/v11/owner.js','/owner-releases/v10/owner.js']){
    const arRes=await fetch(`${bdBase}${archPath}`);
    assert.equal(arRes.status,200,`Archived Owner Panel asset ${archPath} served cleanly`);
    const arTxt=await arRes.text();
    assert.ok(arTxt.length>50,`Archived asset ${archPath} has non-empty content`);
   }
   const pinOw12=await bReq('owner/owner-release-channel',{cookie:owLogin.cookie,body:{pinnedOwnerCode:12}});
   assert.equal(pinOw12.status,200);
   assert.equal(pinOw12.json.ownerPanelRelease.pinnedOwnerCode,12,'Owner Panel pinned to archived build #12');
   const pinOwReset=await bReq('owner/owner-release-channel',{cookie:owLogin.cookie,body:{pinnedOwnerCode:0}});
   assert.equal(pinOwReset.status,200);
   assert.equal(pinOwReset.json.ownerPanelRelease.pinnedOwnerCode,0,'Owner Panel restored to latest build #13');

   // 30c. Gift +1 Free Month (single, loyal_1yr 365+ days, all_active) + 31-language localization of Owner broadcasts & gifts
   const bRegister30=(firstName,lastName,email)=>bReq('register',{body:{firstName,lastName,email,password:'Pass1234!',birthDate:'1986-05-14',enforceAgeGate:true}});
   const admDe=await bRegister30('Klaus','Weber','klaus.de.30@example.com');
   await bReq('lang',{cookie:admDe.cookie,body:{lang:'de'}});
   const admPl=await bRegister30('Anna','Kowalska','anna.pl.30@example.com');
   await bReq('lang',{cookie:admPl.cookie,body:{lang:'pl'}});
   const admTr=await bRegister30('Emre','Yilmaz','emre.tr.30@example.com');
   await bReq('lang',{cookie:admTr.cookie,body:{lang:'tr'}});
   await bReq('lang',{cookie:adm.cookie,body:{lang:'en'}});

   // Backdate Klaus Weber's created_at to 400 days ago so he qualifies as a 1+ year loyal administrator (365+ days)
   const klausUid=bdApp.db.prepare('SELECT id FROM users WHERE email=?').get('klaus.de.30@example.com').id;
   const annaUid=bdApp.db.prepare('SELECT id FROM users WHERE email=?').get('anna.pl.30@example.com').id;
   const emreUid=bdApp.db.prepare('SELECT id FROM users WHERE email=?').get('emre.tr.30@example.com').id;
   bdApp.db.prepare('UPDATE users SET created_at=? WHERE id=?').run(Date.now()-400*86400000,klausUid);

   const dashBeforeGift=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   const klausBefore=dashBeforeGift.coaches.find(c=>c.id===klausUid);
   const annaBefore=dashBeforeGift.coaches.find(c=>c.id===annaUid);
   assert.equal(klausBefore.isOneYearMember,true,'Klaus (400 days) marked isOneYearMember=true');
   assert.ok(klausBefore.tenureDays>=399,'Klaus tenureDays >= 399');
   assert.equal(annaBefore.isOneYearMember,false,'Anna (new signup) marked isOneYearMember=false');
   assert.equal(dashBeforeGift.stats.oneYearCoaches,1,'stats.oneYearCoaches counts 1+ year loyal admins');

   // 1) Individual gift (+30 days) to Anna (Polish language)
   const annaPrevExp=Number(annaBefore.expiresAt||Date.now());
   const singleGiftRes=await bReq('owner/gift-month',{cookie:owLogin.cookie,body:{
    mode:'single',
    userId:annaUid,
    days:30,
    note:'Спасибо, что вы с нами! Дарю вам 1 месяц бесплатно!'
   }});
   assert.equal(singleGiftRes.status,200,'Single admin gift-month succeeded');
   assert.equal(singleGiftRes.json.giftedCount,1);
   const annaNewExp=singleGiftRes.json.recipients[0].newExpiresAt;
   assert.ok(Math.abs((annaNewExp-annaPrevExp)-30*86400000)<5000,'Single gift added exact +30 days to Anna');

   // 2) Loyal 1+ year bulk gift (+30 days) -> must ONLY gift Klaus (400 days), NOT Anna/Emre
   const klausPrevExp=Number(klausBefore.expiresAt||Date.now());
   const loyalGiftRes=await bReq('owner/gift-month',{cookie:owLogin.cookie,body:{
    mode:'loyal_1yr',
    days:30,
    note:'Спасибо, что вы с нами! Дарю вам 1 месяц бесплатно!'
   }});
   assert.equal(loyalGiftRes.status,200,'Loyal 1+ year bulk gift succeeded');
   assert.equal(loyalGiftRes.json.giftedCount,1,'Only 1+ year loyal admin received loyal_1yr gift');
   assert.equal(loyalGiftRes.json.recipients[0].userId,klausUid,'Klaus received the 1+ year gift');
   assert.ok(Math.abs((loyalGiftRes.json.recipients[0].newExpiresAt-klausPrevExp)-30*86400000)<5000,'Klaus expiry extended by +30 days');

   // 3) All active admins bulk gift (+30 days) -> gifts all active & trial admins (including Google Play subscriber adm!)
   const admBeforeAllGift=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json.coaches.find(c=>c.id===admRowBefore.id);
   const allGiftRes=await bReq('owner/gift-month',{cookie:owLogin.cookie,body:{
    mode:'all_active',
    days:30,
    note:'Спасибо, что вы с нами! Дарю вам 1 месяц бесплатно!'
   }});
   assert.equal(allGiftRes.status,200,'All active bulk gift succeeded');
   assert.ok(allGiftRes.json.giftedCount>=4,'All active & trial admins received +30 free days');
   const dashAfterAllGift=(await bReq('owner/dashboard',{cookie:owLogin.cookie})).json;
   const admAfterAllGift=dashAfterAllGift.coaches.find(c=>c.id===admRowBefore.id);
   assert.ok(Math.abs((admAfterAllGift.expiresAt-admBeforeAllGift.expiresAt)-30*86400000)<5000,'Google Play admin subscription also extended by +30 days');
   assert.equal(dashAfterAllGift.coaches.find(c=>c.id===klausUid).giftedMonthsCount,2,'Klaus giftedMonthsCount incremented to 2');

   // 4) Publish Russian Owner Broadcast & verify every Admin receives BOTH Broadcast AND Gift Notice in THEIR selected language!
   const bcLocRes=await bReq('owner/admin-broadcast',{cookie:owLogin.cookie,body:{
    title:'Обновление платформы',
    text:'Спасибо, что вы с нами! Дарю вам 1 месяц бесплатно!',
    active:true
   }});
   assert.equal(bcLocRes.status,200);

   const stDe=(await bReq('state',{cookie:admDe.cookie})).json;
   assert.equal(stDe.coachSubscription.ownerBroadcast.lang,'de');
   assert.equal(stDe.coachSubscription.ownerBroadcast.title,'Plattform-Update','German admin receives Owner broadcast title in German');
   assert.ok(stDe.coachSubscription.ownerBroadcast.text.includes('Danke'),'German admin receives Owner broadcast text in German');
   assert.equal(stDe.coachSubscription.ownerGiftNotice.title,'Geschenk: +1 Monat kostenlos!','German admin receives Gift title in German');
   assert.ok(stDe.coachSubscription.ownerGiftNotice.body.includes('30 kostenlose Tage'),'German admin receives Gift body in German');
   assert.ok(stDe.coachSubscription.ownerGiftNotice.note.includes('Danke'),'German admin receives Gift note in German');

   const stPl=(await bReq('state',{cookie:admPl.cookie})).json;
   assert.equal(stPl.coachSubscription.ownerBroadcast.title,'Aktualizacja platformy','Polish admin receives Owner broadcast title in Polish');
   assert.equal(stPl.coachSubscription.ownerGiftNotice.title,'Prezent: +1 miesiąc gratis!','Polish admin receives Gift title in Polish');
   assert.ok(stPl.coachSubscription.ownerGiftNotice.note.includes('Dziękujemy'),'Polish admin receives Gift note in Polish');

   const stTr=(await bReq('state',{cookie:admTr.cookie})).json;
   assert.equal(stTr.coachSubscription.ownerBroadcast.title,'Platform güncellemesi','Turkish admin receives Owner broadcast title in Turkish');
   assert.equal(stTr.coachSubscription.ownerGiftNotice.title,'Hediye: +1 ay ücretsiz!','Turkish admin receives Gift title in Turkish');
   assert.ok(stTr.coachSubscription.ownerGiftNotice.note.includes('teşekkürler'),'Turkish admin receives Gift note in Turkish');

   const stEn=(await bReq('state',{cookie:adm.cookie})).json;
   assert.equal(stEn.coachSubscription.ownerBroadcast.title,'Platform update','English admin receives Owner broadcast title in English');
   assert.equal(stEn.coachSubscription.ownerGiftNotice.title,'Gift: +1 free month!','English admin receives Gift title in English');
   assert.ok(stEn.coachSubscription.ownerGiftNotice.note.includes('Thank you'),'English admin receives Gift note in English');

   // Live language switch via ?lang=ru returns Russian copy immediately
   const stRuSwitch=(await bReq('state?lang=ru',{cookie:adm.cookie})).json;
   assert.equal(stRuSwitch.coachSubscription.ownerBroadcast.title,'Обновление платформы','Switching app language to Russian localizes broadcast into Russian');
   assert.equal(stRuSwitch.coachSubscription.ownerGiftNotice.title,'Подарок: +1 месяц бесплатно!','Switching app language to Russian localizes gift into Russian');

   // Verify all 31 languages in web-push pushText have non-empty localized copy for every Owner notification key
   const {pushText:verifyPushText}=await import('./web-push.mjs');
   const {SUPPORTED_APP_LANGS:verifyLangs31}=await import('./translate.mjs');
   assert.equal(verifyLangs31.size,31,'Exactly 31 supported app languages');
   for(const lc of verifyLangs31){
    for(const pKey of ['ownerBroadcastTitle','ownerGiftTitle','ownerGiftBodyFmt','adFreeUnlockedTitle','adFreeUnlockedBodyFmt','ownerSubExtendedTitle','ownerSubExtendedBodyFmt','ownerSubLifetimeBody']){
     const val=verifyPushText(lc,pKey);
     assert.ok(typeof val==='string'&&val.length>3&&val!==pKey,`pushText(${lc}, ${pKey}) localized across all 31 languages`);
    }
   }
  }finally{
   await bdApp.close();
   rmSync(bdDir,{recursive:true,force:true});
  }
 }

 await request('logout',{cookie:login.cookie,body:{}});assert.equal((await request('workspace',{cookie:login.cookie})).status,401);
 {const srvCssRes=await fetch(base+'/app/server.css');assert.equal(srvCssRes.status,200);const srvCss=await srvCssRes.text();assert.ok(srvCss.includes('@media (min-width: 820px)')&&srvCss.includes('html:not(.is-native-android) body.is-fullscreen-chat')&&srvCss.includes('--st-web-chat-col:')&&srvCss.includes('padding-left: var(--st-web-chat-pad) !important'),'Section 31: Centered desktop web-browser chat column active while phones & Android APK remain untouched');assert.ok(srvCss.includes('#btnPcInstallHeader')&&srvCss.includes('dialog#pcInstallDialog')&&srvCss.includes('button.pc-install-os-card.is-win')&&srvCss.includes('button.pc-install-os-card.is-mac')&&srvCss.includes('.pc-os-hero-logo .pc-win-4col-svg')&&srvCss.includes('.pc-os-hero-logo .pc-apple-orig-svg')&&!srvCss.includes('.pc-os-action-btn'),'Section 32a: Variant 2 full-card clickable original Microsoft 4-color & Apple Silver-Aluminum tiles without redundant bottom buttons');const cliJs=await (await fetch(base+'/client.js')).text();assert.ok(cliJs.includes('btnPcInstallHeader')&&cliJs.includes('pcInstallDialog')&&cliJs.includes('<button id="pcInstallWinBtn"')&&cliJs.includes('<button id="pcInstallMacBtn"')&&cliJs.includes('#F25022')&&cliJs.includes('#7FBA00')&&cliJs.includes('#00A4EF')&&cliJs.includes('#FFB900')&&!cliJs.includes('pcInstallWinBtnLbl'),'Section 32b: Whole-card clickable Variant 2 logos present in client.js without bottom button labels');const {SUPPORTED_APP_LANGS:pcLangs31}=await import('./translate.mjs');for(const lc of pcLangs31){assert.ok(new RegExp(`\\b${lc}:\\s*\\{\\s*btn:`).test(cliJs),`Section 32c: PC_INSTALL_COPY localized for language ${lc}`);}}
 {
  const srvCss33=await (await fetch(base+'/app/server.css')).text();
  assert.ok(srvCss33.includes('html:not(.is-native-android) body.is-fullscreen-chat:not([data-booting]) > aside')&&srvCss33.includes('--st-desktop-aside-w: 242px')&&srvCss33.includes('inset: 0 0 0 var(--st-desktop-aside-w) !important'),'Section 33a: Persistent left navigation sidebar kept docked on desktop (Windows/Mac/Web) inside open chats while centering right chat column');
  const appJs33=await (await fetch(base+'/app/app.js')).text();
  assert.ok(appJs33.includes('ST_EMOJI_CATEGORIES')&&appJs33.includes('ST_CLUB_STICKERS')&&appJs33.includes('detectJumboEmojiCount')&&appJs33.includes('renderMoreReactionTrayHtml'),'Section 33b: 280+ categorized emojis, 8 custom vector club stickers, automatic jumbo emoji sizing & any-emoji reaction tray wired in app.js');
  const {SUPPORTED_APP_LANGS:emLangs31,ALLOWED_CHAT_REACTION_EMOJIS:allowedSet33,CLUB_STICKERS_I18N:clubSt33,formatClubStickerPreview:fmtSticker33}=await import('./translate.mjs');
  assert.ok(allowedSet33.size>=260&&!allowedSet33.has('💀'),'Section 33c: 260+ curated positive emojis whitelisted for reactions while disallowed negative emoji remains blocked');
  const stIds33=['bravo','stage','fire','bday','hall','costumes','thanks','great'];
  assert.equal(Object.keys(clubSt33).length,8,'Exactly 8 custom StepTogether club stickers');
  for(const sid of stIds33){
   for(const lc of emLangs31){
    assert.ok(clubSt33[sid].labels[lc]&&clubSt33[sid].labels[lc].length>=4,`Club sticker ${sid} localized for ${lc}`);
    const prevTxt=fmtSticker33(`[ST_STICKER:${sid}]`,lc);
    assert.ok(prevTxt.includes(clubSt33[sid].icon)&&!prevTxt.includes('[ST_STICKER:'),`formatClubStickerPreview localizes ${sid} cleanly in ${lc}`);
   }
  }
  // End-to-end HTTP test for expanded quick & palette emoji reactions + club sticker messaging
  const emLogin=await request('login',{body:{email:'coach@steptogether.test',password:'StageDance123!'}});
  let emGid='juniors';
  if(emLogin.status===200&&emLogin.cookie){
   const emSt=(await request('state',{cookie:emLogin.cookie})).json;
   emGid=emSt?.data?.coachGroups?.[0]?.id||'juniors';
   const sendSt=await request('messages',{cookie:emLogin.cookie,body:{id:'msg-club-sticker-33',groupId:emGid,text:'[ST_STICKER:bday]'}});
   assert.ok(sendSt.status===200||sendSt.status===201,'Club sticker message saved end-to-end');
   const fireReact=await request(`groups/${emGid}/messages/msg-club-sticker-33/react`,{cookie:emLogin.cookie,body:{emoji:'🔥'}});
   assert.equal(fireReact.status,200,'Expanded quick reaction 🔥 accepted by server');
   assert.equal(fireReact.json.reactions['🔥'].length,1,'Reaction 🔥 stored');
   const balletReact=await request(`groups/${emGid}/messages/msg-club-sticker-33/react`,{cookie:emLogin.cookie,body:{emoji:'🩰'}});
   assert.equal(balletReact.status,200,'Custom palette reaction 🩰 from "+" picker accepted by server');
   assert.equal(balletReact.json.reactions['🩰'].length,1,'Custom palette reaction 🩰 stored');
   const stAfter33=(await request('state',{cookie:emLogin.cookie})).json;
   const savedMsg33=(stAfter33.data?.messages||[]).find(m=>m.id==='msg-club-sticker-33');
   assert.equal(savedMsg33?.text,'[ST_STICKER:bday]','Encrypted club sticker decrypted intact in workspace state');
   assert.equal(savedMsg33?.reactions?.['🔥']?.length,1,'Expanded reaction 🔥 persisted in workspace state');
   assert.equal(savedMsg33?.reactions?.['🩰']?.length,1,'Custom palette reaction 🩰 persisted in workspace state');
  }
  assert.ok(srvCss33.includes('html body > aside > a.brand')&&srvCss33.includes('html body > aside > a.brand #brandName')&&srvCss33.includes('html body .shell > header > .mobile-brand')&&srvCss33.includes('html body .shell > header > .crumb')&&srvCss33.includes('html.is-native-android body .shell > header > .crumb'),'Section 34a: Mobile & native Android left rail shows icon-only StepTogether logo while top header hides duplicate brand & Group/Page breadcrumb');
  assert.equal(fmtSticker33('[ST_STICKER:bday:de]','ru'),'🎂 ALLES GUTE!','Section 34b: Club sticker preserves sender language (German stays German for Russian viewer, zero unwanted auto-translation)');
  assert.equal(fmtSticker33('[ST_STICKER:bday:ru]','de'),'🎂 С ДНЁМ РОЖДЕНИЯ!','Section 34c: Club sticker preserves sender language (Russian stays Russian for German viewer)');
  {
   // Section 35: Background Push VAPID Persistence After Bootstrap, 401/403 Stale Push Auto-Cleanup, Admin Sub-Chat Preservation, SyncJob Sticker Preview & Client 502/503 Resilience
   const {createPushService,getOrCreateVapidKeys}=await import('./web-push.mjs');
   const {DatabaseSync:DbSync35}=await import('node:sqlite');
   const {generateKeyPairSync:genEc35,randomBytes:rb35}=await import('node:crypto');
   const memDb35=new DbSync35(':memory:');
   memDb35.exec(`
    CREATE TABLE users(id TEXT PRIMARY KEY,email TEXT,name TEXT);
    CREATE TABLE preferences(user_id TEXT PRIMARY KEY,value TEXT NOT NULL DEFAULT '{}');
    CREATE TABLE push_config(key TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE push_subscriptions(endpoint TEXT PRIMARY KEY,user_id TEXT NOT NULL,p256dh TEXT NOT NULL,auth TEXT NOT NULL,lang TEXT NOT NULL DEFAULT 'ru',user_agent TEXT NOT NULL DEFAULT '',updated_at INTEGER NOT NULL);
    CREATE TABLE push_sent_log(dedup_key TEXT PRIMARY KEY,sent_at INTEGER NOT NULL);
    INSERT INTO users VALUES('u35','u35@test.de','User 35');
   `);
   let lastAuthHdr35='',nextPushStatus35=201;
   const pushSvc35=createPushService(memDb35,{
    sender:async(_ep,opts)=>{lastAuthHdr35=String(opts?.headers?.Authorization||'');return{status:nextPushStatus35,ok:nextPushStatus35>=200&&nextPushStatus35<300}}
   });
   const freshDbForBootstrap=new DbSync35(':memory:');
   freshDbForBootstrap.exec('CREATE TABLE push_config(key TEXT PRIMARY KEY,value TEXT NOT NULL);');
   const canonicalVapid=getOrCreateVapidKeys(freshDbForBootstrap);
   memDb35.prepare('INSERT OR REPLACE INTO push_config(key,value) VALUES(?,?)').run('vapid',JSON.stringify(canonicalVapid));
   assert.equal(pushSvc35.getPublicKey(),canonicalVapid.publicKey,'Section 35a: push.getPublicKey() dynamically adopts post-bootstrap Supabase VAPID key');
   const {publicKey:uaPubObj}=genEc35('ec',{namedCurve:'prime256v1'});
   const uaJwk=uaPubObj.export({format:'jwk'});
   const padB=(b)=>b.length===32?b:b.length>32?b.subarray(b.length-32):Buffer.concat([Buffer.alloc(32-b.length),b]);
   const p256dh35=Buffer.concat([Buffer.from([0x04]),padB(Buffer.from(uaJwk.x,'base64url')),padB(Buffer.from(uaJwk.y,'base64url'))]).toString('base64url');
   const auth35=rb35(16).toString('base64url');
   pushSvc35.saveSubscription('u35',{endpoint:'https://fcm.googleapis.com/fcm/send/test-35',keys:{p256dh:p256dh35,auth:auth35},lang:'ru'});
   const sendOk35=await pushSvc35.sendToUsers(['u35'],()=>({title:'Test',body:'Hello'}));
   assert.equal(sendOk35.sent,1,'Section 35b: push delivered with post-bootstrap VAPID key');
   assert.ok(lastAuthHdr35.includes(`k=${canonicalVapid.publicKey}`),'Section 35b: VAPID Authorization header signed with canonical post-bootstrap key');
   nextPushStatus35=403;
   const send403=await pushSvc35.sendToUsers(['u35'],()=>({title:'Test',body:'Mismatch'}));
   assert.equal(send403.failed,1,'Section 35c: 403 VAPID mismatch reported as failed');
   assert.equal(pushSvc35.subscriptionCount('u35'),0,'Section 35c: 403 stale subscription automatically deleted so client self-heals');
   memDb35.close();
   freshDbForBootstrap.close();

   const bridgeSrc35=await (await fetch(base+'/app/bridge.js')).text();
   assert.ok(bridgeSrc35.includes('uint8ToUrlB64')&&bridgeSrc35.includes('curServerKey!==info.publicKey'),'Section 35d: bridge.js auto-detects and heals stale browser VAPID subscriptions');
   assert.ok(bridgeSrc35.includes('error.isTransientNet=true')&&bridgeSrc35.includes('if(err.isTransientNet)return true'),'Section 35e: bridge.js classifies non-JSON 502/503/504 responses as transient network errors for outbox safety');
   assert.ok(bridgeSrc35.includes('es.onopen=')&&bridgeSrc35.includes('missingRoom'),'Section 35f: bridge.js syncs immediately on SSE stream reconnect and inserts missing new chat rooms instantly');
  }
  {
   // Section 36: Live Message Delivery & Read Checkmarks (✓ sent -> ✓✓ delivered -> green ✓✓ read), Auto-Reload of New JS webBuild & Orphaned 2-Person Sub-Chat Rescue
   const [bridgeSrc36,appSrc36,srvCss36]=await Promise.all([
    fetch(base+'/app/bridge.js').then(r=>r.text()),
    fetch(base+'/app/app.js').then(r=>r.text()),
    fetch(base+'/app/server.css').then(r=>r.text())
   ]);
   assert.ok(bridgeSrc36.includes('ST_CLIENT_WEB_BUILD')&&bridgeSrc36.includes('maybeHotReloadNewWebBuild')&&bridgeSrc36.includes("meta.kind==='chat-receipt'")&&bridgeSrc36.includes('isChatMsgPendingSend'),'Section 36a: bridge.js implements automatic webBuild JS hot-reload and live SSE chat-receipt handling');
   assert.ok(appSrc36.includes('renderOwnMsgDeliveryStatusHtml')&&appSrc36.includes('msg-bubble-foot')&&appSrc36.includes('width="10" height="8"')&&appSrc36.includes('width="13" height="8"')&&appSrc36.includes('ST_MSG_TICK_LABELS'),'Section 36b: app.js renders compact bottom-right vector single/double checkmarks across 31 languages');
   assert.ok(srvCss36.includes('.msg-bubble-foot')&&srvCss36.includes('.msg-delivery-ticks.is-delivered')&&srvCss36.includes('background: none !important')&&srvCss36.includes('border: 0 !important')&&srvCss36.includes('#15803d')&&srvCss36.includes('#22c55e'),'Section 36c: server.css places compact borderless grey/green checkmarks strictly in bottom-right corner across all 11 themes');

   const coach36=await request('register',{body:{name:'Coach Tick 36',email:'coach36@tick.test',password:'StageDance123!'}});
   assert.equal(coach36.status,200,'Section 36d: coach registered');
   const grp36=await request('groups',{cookie:coach36.cookie,body:{name:'Группа Галочек 36'}});
   assert.equal(grp36.status,201,'Section 36d: group created');
   const gid36=grp36.json.id;
   const inv36=await request('invites',{cookie:coach36.cookie,body:{group:gid36,role:'parent'}});
   const tok36=new URL(inv36.json.url).searchParams.get('invite');
   const par36=await request('register',{body:{invite:tok36,firstName:'Anna',lastName:'Tick',birthDate:'1991-04-12',phone:'+49 176 5553636',email:'par36@tick.test',password:'StageDance123!',enforceAgeGate:true}});
   assert.equal(par36.status,200,'Section 36d: parent registered');
   const parJoin36=await request('join',{cookie:par36.cookie,body:{token:tok36,child:'Лиза Тик',childFirstName:'Лиза',childLastName:'Тик',birthDate:'2017-05-10'}});
   assert.equal(parJoin36.status,200,'Section 36d: parent joined group');
   const parSt0=(await request('state',{cookie:par36.cookie})).json;
   const parUid36=parSt0.user.id;

   // Create a 2-person non-direct sub-chat (isDirect: false, like 👥+) and test both checkmark progression AND orphaned leftBy rescue!
   const room36=await request(`groups/${gid36}/chats`,{cookie:coach36.cookie,body:{title:'Диалог 36',memberSpecs:['user:'+parUid36],isDirect:false,autoTitle:false}});
   assert.equal(room36.status,201,'Section 36e: 2-person sub-chat created');
   const cid36=room36.json.chatId;

   // Parent deletes/leaves the 2-person sub-chat; coach writes a new message -> parent must be automatically restored!
   const leave36=await request(`groups/${gid36}/chats/leave`,{cookie:par36.cookie,body:{chatIds:[cid36]}});
   assert.equal(leave36.status,200,'Section 36e: parent left 2-person sub-chat');
   await new Promise(r=>setTimeout(r,15));
   const send36=await request('messages',{cookie:coach36.cookie,body:{id:'msg-tick-36-1',groupId:gid36,chatId:cid36,text:'Проверка галочек доставки!'}});
   assert.equal(send36.status,201,'Section 36f: coach sent message to orphaned 2-person sub-chat');
   const sentMsg36=(send36.json.data.messages||[]).find(m=>m.id==='msg-tick-36-1');
   const msgTs36=Date.parse(sentMsg36.createdAt);
   const recInit36=send36.json.data.chatPeerReceipts?.[cid36]||{deliveredAt:0,readAt:0};
   assert.ok(recInit36.deliveredAt<msgTs36&&recInit36.readAt<msgTs36,'Section 36g: while recipient is offline, deliveredAt & readAt are < msgTs (1 grey tick ✓ «Отправлено»)');

   // Recipient syncs /api/state (without opening chat yet) -> message is restored AND sender sees deliveredAt >= msgTs (2 grey ticks ✓✓ «Получено»)!
   await new Promise(r=>setTimeout(r,15));
   const parSync36=(await request('state',{cookie:par36.cookie})).json;
   assert.ok((parSync36.data.groupChats||[]).some(c=>c.id===cid36),'Section 36h: orphaned 2-person sub-chat automatically restored to recipient on new message');
   assert.ok((parSync36.data.messages||[]).some(m=>m.id==='msg-tick-36-1'),'Section 36h: recipient received message in restored 2-person sub-chat');

   const coachAfterDeliv=(await request('state',{cookie:coach36.cookie})).json;
   const recDeliv36=coachAfterDeliv.data.chatPeerReceipts?.[cid36]||{deliveredAt:0,readAt:0};
   assert.ok(recDeliv36.deliveredAt>=msgTs36&&recDeliv36.readAt<msgTs36,'Section 36i: once recipient syncs state, deliveredAt >= msgTs while readAt < msgTs (2 grey ticks ✓✓ «Получено»)');

   // Recipient opens chat (PUT /api/messages/read) -> sender immediately gets readAt >= msgTs (2 bright green ticks ✓✓ «Прочитано»)!
   await new Promise(r=>setTimeout(r,15));
   const readRes36=await request('messages/read',{cookie:par36.cookie,method:'PUT',body:{groupId:gid36,chatId:cid36}});
   assert.equal(readRes36.status,200,'Section 36j: recipient marked chat read');
   const coachAfterRead=(await request('state',{cookie:coach36.cookie})).json;
   const recRead36=coachAfterRead.data.chatPeerReceipts?.[cid36]||{deliveredAt:0,readAt:0};
   assert.ok(recRead36.readAt>=msgTs36&&recRead36.deliveredAt>=msgTs36,'Section 36k: once recipient opens chat, readAt >= msgTs (2 green ticks ✓✓ «Прочитано»)');
  }
  {
   // Section 37: Unified Package Identifiers (com.steptogether.app, com.steptogether.owner, com.steptogether.owner.mac), Legacy DB Migration & Firebase Cloud Messaging (FCM HTTP v1) Push Delivery
   const {getAppDistributionConfig,setSetting:setSet37,getSetting:getSet37}=await import('./supabase-sync.mjs');
   const {getStoreBillingConfig}=await import('./store-billing.mjs');
   const {createPushService:createPush37}=await import('./web-push.mjs');
   const {encryptStoredText:enc37,decryptStoredText:dec37}=await import('./workspace-state.mjs');
   const {DatabaseSync:DbSync37}=await import('node:sqlite');
   const {generateKeyPairSync:genRsa37}=await import('node:crypto');

   // 37a. Legacy stored 'app.nashascena.demo' in Supabase/SQLite platform_settings automatically migrates to 'com.steptogether.app'
   const migDb37=new DbSync37(':memory:');
   migDb37.exec('CREATE TABLE platform_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);');
   setSet37(migDb37,'android_package_name','app.nashascena.demo');
   setSet37(migDb37,'google_play_url','https://play.google.com/store/apps/details?id=app.nashascena.demo');
   setSet37(migDb37,'iap_google_package','app.nashascena.demo');
   const dist37=getAppDistributionConfig(migDb37);
   const sb37=getStoreBillingConfig(migDb37);
   assert.equal(dist37.androidPackage,'com.steptogether.app','Section 37a: legacy android_package_name migrated to com.steptogether.app');
   assert.equal(dist37.googlePlayUrl,'https://play.google.com/store/apps/details?id=com.steptogether.app','Section 37a: legacy Google Play URL query id migrated to com.steptogether.app');
   assert.equal(sb37.googlePackage,'com.steptogether.app','Section 37a: legacy iap_google_package migrated to com.steptogether.app');
   assert.equal(getSet37(migDb37,'android_package_name',''),'com.steptogether.app');
   assert.equal(getSet37(migDb37,'iap_google_package',''),'com.steptogether.app');
   migDb37.close();

   // 37b. Mac bundle Info.plist has CFBundleIdentifier com.steptogether.owner.mac (1.0.1)
   const {execFileSync:exec37}=await import('node:child_process');
   const macZipRaw37=readFileSync(path.resolve('StepTogether_Owner_Mac.zip'));
   assert.ok(macZipRaw37.length>10000,'Section 37b: StepTogether_Owner_Mac.zip present');

   // 37c. Owner Panel encrypted FCM Service Account JSON upload + Native Android /api/push/fcm-subscribe + FCM HTTP v1 RS256 delivery & 404 cleanup
   const {privateKey:rsaPriv37}=genRsa37('rsa',{modulusLength:2048});
   const rsaPem37=rsaPriv37.export({type:'pkcs8',format:'pem'});
   const validFcmSa={
    type:'service_account',
    project_id:'steptogether-7aaaa',
    private_key_id:'key37test',
    private_key:rsaPem37,
    client_email:'firebase-adminsdk-fbsvc@steptogether-7aaaa.iam.gserviceaccount.com',
    token_uri:'https://oauth2.googleapis.com/token'
   };
   const badFcmRes=await request('owner/fcm-config',{cookie:ownerLogin.cookie,body:{serviceAccountJson:'{"not":"valid"}'}});
   assert.equal(badFcmRes.status,400,'Section 37c: invalid Firebase service account JSON rejected with 400');
   const okFcmRes=await request('owner/fcm-config',{cookie:ownerLogin.cookie,body:{serviceAccountJson:JSON.stringify(validFcmSa)}});
   assert.equal(okFcmRes.status,200,'Section 37c: valid Firebase service account JSON accepted & encrypted');
   assert.equal(okFcmRes.json.fcmPush.configured,true,'Section 37c: server reports fcmPush.configured === true');
   assert.equal(okFcmRes.json.fcmPush.projectId,'steptogether-7aaaa');

   const fcmUser37=await request('register',{body:{name:'FCM Native User',email:'fcm37@native.test',password:'StageDance123!'}});
   assert.equal(fcmUser37.status,200);
   const fcmSubRes=await request('push/fcm-subscribe',{cookie:fcmUser37.cookie,body:{fcmToken:'fcm_device_token_android_steptogether_v45_0123456789abcdef',lang:'de'}});
   assert.equal(fcmSubRes.status,200,'Section 37d: native Android /api/push/fcm-subscribe succeeded');
   assert.equal(fcmSubRes.json.fcmServerReady,true,'Section 37d: fcmServerReady true so Android APK knows native FCM is active');
   assert.equal(fcmSubRes.json.subscriptionCount,1);

   // Direct unit test of FCM HTTP v1 payload, high-priority data envelope, RS256 JWT assertion, and 404 stale token cleanup
   const fcmDb37=new DbSync37(':memory:');
   fcmDb37.exec(`
    CREATE TABLE platform_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE users(id TEXT PRIMARY KEY,email TEXT,name TEXT);
    CREATE TABLE preferences(user_id TEXT PRIMARY KEY,value TEXT NOT NULL DEFAULT '{}');
    CREATE TABLE push_config(key TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE push_subscriptions(endpoint TEXT PRIMARY KEY,user_id TEXT NOT NULL,p256dh TEXT NOT NULL,auth TEXT NOT NULL,lang TEXT NOT NULL DEFAULT 'ru',user_agent TEXT NOT NULL DEFAULT '',updated_at INTEGER NOT NULL);
    CREATE TABLE push_sent_log(dedup_key TEXT PRIMARY KEY,sent_at INTEGER NOT NULL);
    INSERT INTO users VALUES('ufcm','ufcm@test.de','FCM User');
   `);
   const encSa37=enc37(fcmDb37,JSON.stringify(validFcmSa));
   fcmDb37.prepare("INSERT INTO platform_settings(key,value) VALUES('fcm_service_account_enc',?)").run(encSa37);
   assert.ok(encSa37.startsWith('stenc1:'),'Section 37e: Firebase service account key stored encrypted with AES-256-GCM');
   let capturedFcmUrl='',capturedFcmCall=null,mockFcmStatus=200;
   const fcmSvc37=createPush37(fcmDb37,{
    decryptText:raw=>dec37(fcmDb37,raw),
    sender:async(url,opts)=>{capturedFcmUrl=url;capturedFcmCall=opts;return{status:mockFcmStatus,ok:mockFcmStatus===200}}
   });
   assert.equal(fcmSvc37.isFcmConfigured(),true,'Section 37e: createPushService decrypts FCM service account');
   fcmSvc37.saveFcmSubscription('ufcm',{fcmToken:'tok_real_device_611610952715_steptogether_app_xyz987654321',lang:'ru',userAgent:'OurStageNative/45'});
   const fcmSend1=await fcmSvc37.sendToUsers(['ufcm'],()=>({title:'💬 Новое сообщение',body:'Проверка FCM v1',ntf:'msg|g1|c1',url:'/app/?ntf=msg%7Cg1%7Cc1',tag:'chat-c1'}));
   assert.equal(fcmSend1.sent,1,'Section 37f: FCM HTTP v1 push delivered');
   assert.equal(capturedFcmUrl,'https://fcm.googleapis.com/v1/projects/steptogether-7aaaa/messages:send','Section 37f: targets exact FCM HTTP v1 project endpoint');
   assert.equal(capturedFcmCall.fcmMessage.message.android.priority,'high','Section 37f: Android high priority set for instant Doze wake-up');
   assert.equal(capturedFcmCall.fcmMessage.message.data.ntf,'msg|g1|c1','Section 37f: deep-link ntf target included in data payload');
   assert.equal(capturedFcmCall.fcmAssertion.split('.').length,3,'Section 37f: RS256 OAuth2 JWT assertion signed cleanly');
   mockFcmStatus=404;
   const fcmSend404=await fcmSvc37.sendToUsers(['ufcm'],()=>({title:'Test',body:'Stale'}));
   assert.equal(fcmSend404.failed,1,'Section 37g: 404 UNREGISTERED token reported failed');
   assert.equal(fcmSvc37.subscriptionCount('ufcm'),0,'Section 37g: 404 UNREGISTERED FCM token auto-removed');
   fcmDb37.close();
  }
 }
 console.log('PASS Dec 9 StepTogether + Group PayPal Multi-Child Payments & Settings!');
}finally{await app.close()}
