import {createHash} from 'node:crypto';
const json=(v,fallback={})=>{try{return JSON.parse(v||'null')??fallback}catch{return fallback}};
const deny=(message='forbidden',status=403)=>{const e=new Error(message);e.status=status;throw e};
const text=(v,max=200)=>typeof v==='string'?v.trim().slice(0,max):'';
export function initWorkspace(db){
 db.exec(`CREATE TABLE IF NOT EXISTS preferences(user_id TEXT PRIMARY KEY REFERENCES users(id),value TEXT NOT NULL DEFAULT '{}');
 CREATE TABLE IF NOT EXISTS annotations(kind TEXT NOT NULL,id TEXT PRIMARY KEY,group_id TEXT NOT NULL REFERENCES groups(id),author_id TEXT NOT NULL REFERENCES users(id),value TEXT NOT NULL);`);
 for(const [table,column]of [['events','details'],['memberships','details']])if(!db.prepare(`PRAGMA table_info(${table})`).all().some(x=>x.name===column))db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} TEXT NOT NULL DEFAULT '{}'`);
 if(!db.prepare('PRAGMA table_info(invites)').all().some(x=>x.name==='child_id'))db.exec("ALTER TABLE invites ADD COLUMN child_id TEXT NOT NULL DEFAULT ''");
}
export function getWorkspaceState(db,user){
 user=db.prepare('SELECT id,name,email,base_role FROM users WHERE id=?').get(user.id)||user;
 const own=db.prepare('SELECT * FROM groups WHERE owner_id=?').all(user.id),member=db.prepare('SELECT m.*,g.name as group_name,g.owner_id,u.name as coach FROM memberships m JOIN groups g ON m.group_id=g.id JOIN users u ON u.id=g.owner_id WHERE m.user_id=?').all(user.id);
 const role=user.base_role==='coach'?'teacher':member.some(m=>m.role==='assistant')?'assistant':member.some(m=>m.role==='parent')?'parent':'student';
 const groupRows=role==='teacher'?own:member.filter(m=>m.role===(role==='student'?'student':role)).map(m=>({id:m.group_id,name:m.group_name,owner_id:m.owner_id}));
 const groups=[...new Map(groupRows.map(g=>[g.id,g])).values()];
 const prefs=json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(user.id)?.value);
 const allowedIds=new Set(groups.map(g=>g.id));
 const members=role==='teacher'?groups.flatMap(g=>db.prepare('SELECT m.*,u.name FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.group_id=?').all(g.id)):member.map(m=>({...m,name:user.name}));
 const assistants=members.filter(m=>m.role==='assistant'&&allowedIds.has(m.group_id)).map(m=>({id:m.id,name:m.name,userId:m.user_id,groupId:m.group_id,permissions:json(m.permissions),joinedDemo:true,status:'joined'}));
 const children=members.filter(m=>m.role==='parent'&&allowedIds.has(m.group_id)).map(m=>{const details=json(m.details),visible=m.user_id===user.id||details.shareBirthday;return{id:'child-'+m.id,name:m.child,group:m.group_id,groupName:groups.find(g=>g.id===m.group_id)?.name||'',coachId:groups.find(g=>g.id===m.group_id)?.owner_id,coachName:db.prepare('SELECT name FROM users WHERE id=?').get(groups.find(g=>g.id===m.group_id)?.owner_id)?.name||'',firstName:details.firstName||m.child,lastName:details.lastName||'',birthDate:visible?details.birthDate||'':'',shareBirthday:!!details.shareBirthday}});
 const coachId=role==='teacher'?user.id:groups[0]?.owner_id||'';
 const ownerProfile=json(db.prepare('SELECT value FROM preferences WHERE user_id=?').get(coachId)?.value).coachProfile||{};
 const events=groups.flatMap(g=>db.prepare('SELECT * FROM events WHERE group_id=? ORDER BY date,start').all(g.id)).map(e=>({...json(e.details),id:e.id,group:e.group_id,title:e.title,type:e.type,date:e.date,time:e.start,endTime:e.end,gather:json(e.details).gather||e.start,createdByAssistantId:assistants.find(a=>a.userId===e.author_id&&a.groupId===e.group_id)?.id,serverAuthorId:e.author_id}));
 const notes=groups.flatMap(g=>db.prepare('SELECT * FROM annotations WHERE group_id=?').all(g.id));
 const data={events,notices:notes.filter(n=>n.kind==='notice').map(n=>({...json(n.value),id:n.id,group:n.group_id})),messages:notes.filter(n=>n.kind==='message').map(n=>({...json(n.value),id:n.id,group:n.group_id})),paymentReminders:notes.filter(n=>n.kind==='payment').map(n=>({...json(n.value),id:n.id,group:n.group_id})),responses:{},invitations:[],groupInvites:[],coachId,coachGroups:groups.map(g=>({id:g.id,name:g.name})),assistants,parentChildren:children,parentName:user.name,parentProfile:prefs.parentProfile||{firstName:user.name,lastName:''},coachProfile:role==='teacher'?(prefs.coachProfile||{firstName:user.name,lastName:''}):ownerProfile.shareBirthday?ownerProfile:{firstName:db.prepare('SELECT name FROM users WHERE id=?').get(coachId)?.name||''},childDetails:Object.fromEntries(children.map(c=>[c.id,{firstName:c.firstName,lastName:c.lastName,birthDate:c.birthDate,shareBirthday:c.shareBirthday}])),childColors:prefs.childColors||{},childPhoneLinks:{},assistantDemoSeeded:true,calendarShowcaseGroups:groups.map(g=>g.id),paymentDemoGroups:groups.map(g=>g.id)};
 if(role==='student')data.studentProfile={id:user.id,name:user.name,group:groups[0]?.id||'',groupName:groups[0]?.name||''};
 if(prefs.selectedChildId&&children.some(c=>c.id===prefs.selectedChildId))data.selectedChildId=prefs.selectedChildId;
 const state={role,data,user:{id:user.id,name:user.name,email:user.email},needsInvitation:user.base_role==='member'&&!groups.length};
 const version=createHash('sha256').update(JSON.stringify(state)).digest('hex');return{...state,version};
}
export function saveWorkspaceState(db,user,{version,ops},groupAccess){
 if(!Array.isArray(ops)||ops.length>100)deny('invalid',400);
 db.exec('BEGIN IMMEDIATE');
 try{
  if(getWorkspaceState(db,user).version!==version)deny('state_changed',409);
  const run=(sql,...args)=>db.prepare(sql).run(...args),get=(sql,...args)=>db.prepare(sql).get(...args);
  for(const op of ops){
   const v=op.value||{},entity=op.entity,id=text(v.id,150);if(!/^[a-zA-Z0-9_-]{1,150}$/.test(id)&&!['profile','colors','selection'].includes(entity))deny('invalid',400);
   if(entity==='group'){
    const old=get('SELECT * FROM groups WHERE id=?',id);if(user.base_role!=='coach'||old&&old.owner_id!==user.id)deny();if(!text(v.name,100))deny('invalid',400);
    if(old)run('UPDATE groups SET name=? WHERE id=?',text(v.name,100),id);else run('INSERT INTO groups VALUES(?,?,?)',id,user.id,text(v.name,100));
   }else if(entity==='event'){
    const old=get('SELECT * FROM events WHERE id=?',id),a=groupAccess(user,v.group);
    if(old&&old.group_id!==v.group&&groupAccess(user,old.group_id).role!=='coach')deny();
    if(a.role!=='coach'&&!(a.role==='assistant'&&(old?(a.permissions.editAll||a.permissions.editOwn&&old.author_id===user.id):a.permissions.createEvents)))deny();
    const date=text(v.date,10),start=text(v.time,5),end=text(v.endTime,5),title=text(v.title),type=v.type;
    if(!title||!['lesson','performance'].includes(type)||!/^\d{4}-\d{2}-\d{2}$/.test(date)||!Number.isFinite(Date.parse(date))||new Date(date).toISOString().slice(0,10)!==date||!/^([01]\d|2[0-3]):[0-5]\d$/.test(start)||!/^([01]\d|2[0-3]):[0-5]\d$/.test(end)||end<=start)deny('invalid_event',400);
    const extra=JSON.stringify({place:text(v.place,500),outfit:text(v.outfit,500),bring:text(v.bring,500),gather:/^([01]\d|2[0-3]):[0-5]\d$/.test(v.gather)?v.gather:start});
    if(old)run('UPDATE events SET group_id=?,title=?,type=?,date=?,start=?,end=?,details=? WHERE id=?',v.group,title,type,date,start,end,extra,id);else run('INSERT INTO events(id,group_id,author_id,title,type,date,start,end,details) VALUES(?,?,?,?,?,?,?,?,?)',id,v.group,user.id,title,type,date,start,end,extra);
   }else if(['notice','message','payment'].includes(entity)){
    const a=groupAccess(user,v.group),old=get('SELECT * FROM annotations WHERE id=?',id);if(old&&(old.group_id!==v.group||old.kind!==entity))deny();
    if(entity==='notice'&&a.role!=='coach'||entity==='payment'&&a.role!=='coach'&&!(a.role==='assistant'&&a.permissions.managePayments))deny();
    if(entity==='message'&&old&&old.author_id!==user.id)deny();
    let value;if(entity==='payment'){
     if(!text(v.title)||!/^\d{4}-\d{2}-\d{2}$/.test(v.dueDate)||!Number.isFinite(Date.parse(v.dueDate))||new Date(v.dueDate).toISOString().slice(0,10)!==v.dueDate)deny('invalid',400);
     value={title:text(v.title),description:text(v.description,2000),amount:text(v.amount,30),dueDate:v.dueDate};
    }else value={title:text(v.title),text:text(v.text,4000),author:user.name,from:user.name,createdAt:old?json(old.value).createdAt:new Date().toISOString(),date:new Date().toISOString()};
    if(!value.title&&!value.text)deny('invalid',400);
    if(old)run('UPDATE annotations SET value=? WHERE id=?',JSON.stringify(value),id);else run('INSERT INTO annotations VALUES(?,?,?,?,?)',entity,id,v.group,user.id,JSON.stringify(value));
   }else if(entity==='assistant'){
    const m=get('SELECT * FROM memberships WHERE id=? AND role=?',id,'assistant');if(!m)deny();
    if(m.user_id===user.id&&v.name){run('UPDATE users SET name=? WHERE id=?',text(v.name,100),user.id);continue}
    if(groupAccess(user,m.group_id).role!=='coach'||groupAccess(user,v.groupId).role!=='coach')deny();
    const p=Object.fromEntries(['createEvents','editOwn','editAll','inviteParents','inviteStudents','managePayments'].map(k=>[k,v.permissions?.[k]===true]));run('UPDATE memberships SET group_id=?,permissions=? WHERE id=?',v.groupId,JSON.stringify(p),id);
   }else if(entity==='child'){
    const m=get('SELECT * FROM memberships WHERE id=? AND user_id=? AND role=?',id.replace(/^child-/,''),user.id,'parent');if(!m)deny();
    if(!text(v.firstName,100))deny('invalid',400);const birth=text(v.birthDate,10);if(birth&&(!/^\d{4}-\d{2}-\d{2}$/.test(birth)||!Number.isFinite(Date.parse(birth))||birth>new Date().toISOString().slice(0,10)))deny('invalid',400);
    const details={firstName:text(v.firstName,100),lastName:text(v.lastName,100),birthDate:birth,shareBirthday:v.shareBirthday===true};run('UPDATE memberships SET child=?,details=? WHERE id=?',[details.lastName,details.firstName].filter(Boolean).join(' '),JSON.stringify(details),m.id);
   }else if(['profile','colors','selection'].includes(entity)){
    const prefs=json(get('SELECT value FROM preferences WHERE user_id=?',user.id)?.value);
    if(entity==='profile'){const profile={firstName:text(v.firstName,100),lastName:text(v.lastName,100),birthDate:text(v.birthDate,10),shareBirthday:v.shareBirthday===true};if(!profile.firstName)deny('invalid',400);const pkey=user.base_role==='coach'?'coachProfile':'parentProfile';prefs[pkey]=profile;run('UPDATE users SET name=? WHERE id=?',[profile.lastName,profile.firstName].filter(Boolean).join(' '),user.id)}
    if(entity==='colors'){const allowed=new Set(db.prepare('SELECT id FROM memberships WHERE user_id=? AND role=?').all(user.id,'parent').map(m=>'child-'+m.id));prefs.childColors=Object.fromEntries(Object.entries(v).filter(([k,c])=>allowed.has(k)&&/^#[a-f0-9]{6}$/i.test(c)))}
    if(entity==='selection')prefs.selectedChildId=text(v.child,150);
    run('INSERT INTO preferences VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value',user.id,JSON.stringify(prefs));
   }else deny('invalid',400);
  }
  db.exec('COMMIT');return getWorkspaceState(db,user);
 }catch(error){db.exec('ROLLBACK');throw error}
}
