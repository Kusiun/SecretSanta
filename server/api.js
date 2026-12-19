const enc = new TextEncoder();
const jsonHeaders = {"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"};
const alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function bytes(n){return crypto.getRandomValues(new Uint8Array(n))}
function b64(a){return btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"")}
function unb64(s){return Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0))}
async function hash(t){return b64(await crypto.subtle.digest("SHA-256",enc.encode(t)))}
function codeGen(){return [...bytes(10)].map(x=>alphabet[x&31]).join("")}
function randomInt(n){let a;const limit=Math.floor(4294967296/n)*n;do{a=crypto.getRandomValues(new Uint32Array(1))[0]}while(a>=limit);return a%n}
function assignments(n){let a;do{a=Array.from({length:n},(_,i)=>i);for(let i=n-1;i>0;i--){const j=randomInt(i+1);[a[i],a[j]]=[a[j],a[i]]}}while(a.some((x,i)=>x===i));return a}
class HttpError extends Error{constructor(status,message){super(message);this.status=status}}
const fail=(s,m)=>{throw new HttpError(s,m)};
function text(value,max,required=false){if(typeof value!=="string")fail(400,"Проверьте заполнение полей.");const t=value.trim();if(t.length>max||required&&!t)fail(400,"Проверьте длину полей.");return t}
function normalizeName(n){return n.normalize("NFKC").toLowerCase().replace(/\s+/g," ")}
function roomCode(value){const c=String(value||"").toUpperCase().replace(/[\s-]/g,"");if(!/^[A-HJ-NP-Z2-9]{10}$/.test(c))fail(400,"Проверьте код комнаты.");return c}
function details(b){const date=text(b.date||"",10);if(date&&(!/^\d{4}-\d{2}-\d{2}$/.test(date)||date<"1000-01-01"||!Number.isFinite(Date.parse(date+"T00:00:00Z"))||new Date(date+"T00:00:00Z").toISOString().slice(0,10)!==date))fail(400,"Проверьте дату обмена.");return {title:text(b.title,80,true),budget:text(b.budget||"",60),date,rules:text(b.rules||"",500)}}
async function member(b,organizer=false){
 const name=text(b.name,60,true),wish=text(b.wish||"",200),p=b.publicKey;
 if(!p||p.kty!=="EC"||p.crv!=="P-256"||!/^[-_A-Za-z0-9]{43}$/.test(p.x||"")||!/^[-_A-Za-z0-9]{43}$/.test(p.y||"")||p.d)fail(400,"Не удалось создать личный ключ.");
 const publicKey={kty:"EC",crv:"P-256",x:p.x,y:p.y,ext:true,key_ops:[]};
 try{await crypto.subtle.importKey("jwk",publicKey,{name:"ECDH",namedCurve:"P-256"},false,[])}catch{fail(400,"Некорректный личный ключ.")}
 let token=b64(bytes(32)),keyBackup=null;
 if(b.loginToken!==undefined||b.keyBackup!==undefined){
  const k=b.keyBackup;
  if(typeof b.loginToken!=="string"||!/^[-_A-Za-z0-9]{43}$/.test(b.loginToken)||
     !k||k.v!==1||typeof k.iv!=="string"||!/^[-_A-Za-z0-9]{16}$/.test(k.iv)||
     typeof k.ciphertext!=="string"||!/^[-_A-Za-z0-9]{24,1200}$/.test(k.ciphertext))
   fail(400,"Не удалось создать короткий личный ключ.");
  token=b.loginToken;keyBackup={v:1,iv:k.iv,ciphertext:k.ciphertext};
 }
 const id=b64(bytes(12));
 return {token,record:{id,tokenHash:await hash(token),name,wish,publicKey,keyBackup,organizer,playing:organizer?b.playing!==false:true}};
}
async function load(store,code){
 const room=await store.read(code);
 if(!room)fail(404,"Комната не найдена. Проверьте код.");
 return room;
}
async function change(store,code,fn){
 const result=await store.change(code,fn);
 if(result===null)fail(404,"Комната не найдена. Проверьте код.");
 return result;
}
function bearer(req){
 const token=req.headers.get("Authorization")?.match(/^Bearer ([-_A-Za-z0-9]{43})$/)?.[1];
 if(!token)fail(401,"Войдите в личный кабинет.");
 return token;
}
async function authenticate(req,room){
 const h=await hash(bearer(req)),me=room.members.find(p=>p.tokenHash===h);
 if(!me)fail(401,"Личный ключ не подходит или участник удалён.");
 return me;
}
function publicRoom(room,me){
 return {code:room.code,title:room.title,budget:room.budget,date:room.date,rules:room.rules,drawn:room.drawn,createdAt:room.createdAt,
  me:{id:me.id,name:me.name,wish:me.wish,organizer:me.organizer,playing:me.playing},
  members:room.members.map(p=>({id:p.id,name:p.name,organizer:p.organizer,playing:p.playing})),
  ticket:room.drawn&&me.playing?room.tickets[me.id]||null:null};
}
async function seal(publicKey,content,context){
 const ephemeral=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveKey"]);
 const pub=await crypto.subtle.importKey("jwk",publicKey,{name:"ECDH",namedCurve:"P-256"},false,[]);
 const key=await crypto.subtle.deriveKey({name:"ECDH",public:pub},ephemeral.privateKey,{name:"AES-GCM",length:256},false,["encrypt"]);
 const iv=bytes(12);
 const ciphertext=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:enc.encode(context)},key,enc.encode(JSON.stringify(content)));
 const jwk=await crypto.subtle.exportKey("jwk",ephemeral.publicKey);
 return {ephemeral:{kty:"EC",crv:"P-256",x:jwk.x,y:jwk.y,ext:true,key_ops:[]},iv:b64(iv),ciphertext:b64(ciphertext)};
}
function reply(data,status=200){return new Response(JSON.stringify(data),{status,headers:jsonHeaders})}
async function body(req){const ct=req.headers.get("Content-Type")||"";if(!ct.startsWith("application/json"))fail(415,"Ожидался JSON.");const raw=await req.text();if(raw.length>12000)fail(413,"Слишком большой запрос.");try{const b=JSON.parse(raw);if(!b||typeof b!=="object"||Array.isArray(b))throw 0;return b}catch{fail(400,"Некорректный запрос.")}}
async function api(req,db,url){
 const path=url.pathname;
 if(req.method==="GET"&&path==="/api/login"){
  const tokenHash=await hash(bearer(req));
  const result=await db.findByTokenHash(tokenHash);
  if(!result)fail(401,"Личный ключ не подходит или участник удалён.");
  const {room,me}=result;
  if(!me.keyBackup)fail(401,"Для этого кабинета используйте исходный длинный ключ.");
  return reply({room:publicRoom(room,me),keyBackup:me.keyBackup});
 }
 if(req.method==="POST"&&path==="/api/create"){
  const b=await body(req),d=details(b),m=await member(b,true);
  for(let i=0;i<5;i++){
   const code=codeGen(),room={code,...d,createdAt:new Date().toISOString(),drawn:false,members:[m.record],tickets:{}};
   if(await db.create(room))return reply({token:m.token,code,room:publicRoom(room,m.record)},201);
  }
  fail(503,"Не удалось создать комнату. Попробуйте снова.");
 }
 if(req.method==="POST"&&path==="/api/join"){
  const b=await body(req),code=roomCode(b.code),m=await member(b,false);
  const result=await change(db,code,room=>{
   if(room.drawn)fail(409,"Жеребьёвка уже состоялась. Вход новых участников закрыт.");
   if(room.members.length>=60)fail(409,"В комнате уже 60 человек.");
   if(room.members.some(p=>normalizeName(p.name)===normalizeName(m.record.name)))fail(409,"Это имя уже занято. Используйте другое имя или войдите по своему ключу.");
   room.members.push(m.record);
   return {code,token:m.token,room:publicRoom(room,m.record)};
  });return reply(result,201);
 }
 const route=path.match(/^\/api\/rooms\/([A-HJ-NP-Z2-9]{10})(?:\/(profile|settings|remove|draw))?$/);
 if(!route)fail(404,"Страница не найдена.");
 const [,code,action]=route;
 if(req.method==="GET"&&!action){const room=await load(db,code);const me=await authenticate(req,room);return reply(publicRoom(room,me))}
 if(req.method!=="POST"||!action)fail(405,"Метод не поддерживается.");
 const b=await body(req);
 const result=await change(db,code,async room=>{
  const me=await authenticate(req,room);
  if(room.drawn)fail(409,"Жеребьёвка уже завершена. Изменения отключены.");
  if(action==="profile"){
   const name=text(b.name,60,true),wish=text(b.wish||"",200);
   if(room.members.some(p=>p.id!==me.id&&normalizeName(p.name)===normalizeName(name)))fail(409,"Имя уже занято.");
   me.name=name;me.wish=wish;
  }else{
   if(!me.organizer)fail(403,"Это действие доступно только организатору.");
   if(action==="settings"){
    Object.assign(room,details(b));me.playing=b.playing!==false;
   }else if(action==="remove"){
    const id=text(b.id,40,true);
    if(id===me.id)fail(400,"Организатора нельзя удалить.");
    if(!room.members.some(p=>p.id===id))fail(404,"Участник не найден.");
    room.members=room.members.filter(p=>p.id!==id);
   }else if(action==="draw"){
    const players=room.members.filter(p=>p.playing);
    if(players.length<4)fail(400,"Для анонимной игры нужно минимум 4 участника.");
    const picks=assignments(players.length);
    const sealed=await Promise.all(players.map((p,i)=>{
     const r=players[picks[i]];
     return seal(p.publicKey,{recipient:r.name,wish:r.wish},room.code+":"+p.id);
    }));
    room.tickets=Object.fromEntries(players.map((p,i)=>[p.id,sealed[i]]));
    room.drawn=true;
   }
  }
  return publicRoom(room,me);
 });return reply(result);
}

export async function handleApi(req,store){
 try{return await api(req,store,new URL(req.url))}
 catch(e){
  if(e instanceof HttpError)return reply({error:e.message},e.status);
  if(e?.code==="ER_DUP_ENTRY")return reply({error:"Ключ уже используется. Повторите регистрацию."},409);
  if(e?.code==="ER_LOCK_DEADLOCK"||e?.code==="ER_LOCK_WAIT_TIMEOUT")return reply({error:"Комната временно занята. Попробуйте ещё раз."},409);
  console.error("API error",e?.code||e?.name||"Error");
  return reply({error:"Не удалось выполнить запрос. Попробуйте ещё раз."},500);
 }
}
