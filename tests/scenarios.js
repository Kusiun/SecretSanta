import {test} from "node:test";
import assert from "node:assert/strict";
import {handleApi} from "../server/api.js";
import {makeShortAccount,shortToken,restoreShortAccount} from "../web/key-tools.js";
const enc=new TextEncoder(),dec=new TextDecoder();
async function keypair(){
 const k=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveKey"]);
 return {publicKey:await crypto.subtle.exportKey("jwk",k.publicKey),key:k.privateKey};
}
async function decrypt(ticket,privateKey,context){
 const pub=await crypto.subtle.importKey("jwk",ticket.ephemeral,{name:"ECDH",namedCurve:"P-256"},false,[]);
 const key=await crypto.subtle.deriveKey({name:"ECDH",public:pub},privateKey,{name:"AES-GCM",length:256},false,["decrypt"]);
 return JSON.parse(dec.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:Buffer.from(ticket.iv,"base64url"),additionalData:enc.encode(context)},key,Buffer.from(ticket.ciphertext,"base64url"))));
}
export function runScenarios(store,createdCodes=new Set()){
 async function call(path,method="GET",body,token){
  const headers={};if(body!==undefined)headers["Content-Type"]="application/json";if(token)headers.Authorization="Bearer "+token;
  const r=await handleApi(new Request("https://example.test"+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body)}),store);
  const data=await r.json();if(path==="/api/create"&&r.status===201)createdCodes.add(data.code);
  return {status:r.status,data};
 }
 async function create(playing=true){
  const k=await keypair();
  const r=await call("/api/create","POST",{title:"Тайный Санта 🎄",name:"Организатор",budget:"25 €",date:"2026-12-30",wish:"Книга",playing,publicKey:k.publicKey});
  assert.equal(r.status,201);return {...r.data,key:k.key};
 }
 async function join(code,name){
  const k=await keypair(),r=await call("/api/join","POST",{code,name,wish:"Подарок "+name,publicKey:k.publicKey});
  assert.equal(r.status,201);return {...r.data,key:k.key};
 }
 test("Organizer and participant access, profile, valid date and duplicate names",async()=>{
  const host=await create(),path="/api/rooms/"+host.code;
  assert.equal((await call(path)).status,401);
  assert.equal((await call(path,"GET",undefined,"A".repeat(43))).status,401);
  assert.equal((await call(path+"/draw","POST",{},host.token)).status,400);
  const p=await join(host.code,"Катя");
  assert.equal((await call(path+"/settings","POST",{title:"test"},p.token)).status,403);
  const update=await call(path+"/profile","POST",{name:"Катерина",wish:"Чай"},p.token);
  assert.equal(update.data.me.wish,"Чай");
  const duplicate=await keypair();
  assert.equal((await call("/api/join","POST",{code:host.code,name:"  КАТЕРИНА ",publicKey:duplicate.publicKey})).status,409);
  assert.equal((await call(path+"/settings","POST",{title:"Новое",date:"2026-02-31"},host.token)).status,400);
  const after=await call(path,"GET",undefined,host.token);
  assert.equal(after.data.title,"Тайный Санта 🎄");
  assert.equal(after.data.date,"2026-12-30");
  assert.equal(after.data.members.length,2);
  assert.ok(after.data.members.every(p=>!p.tokenHash&&!p.publicKey&&!p.wish));
 });
 test("Concurrent joins and one irreversible anonymous draw, even when organizer plays",async()=>{
  const host=await create(),path="/api/rooms/"+host.code;
  const players=[host,...await Promise.all(["Аня","Борис","Вика","Георгий","Даша"].map(name=>join(host.code,name)))];
  assert.equal((await call(path+"/draw","POST",{},players[1].token)).status,403);
  const draws=await Promise.all([call(path+"/draw","POST",{},host.token),call(path+"/draw","POST",{},host.token)]);
  assert.deepEqual(draws.map(x=>x.status).sort(),[200,409]);
  const names=[],receivers=[],tickets=[];
  for(const p of players){
   const r=await call(path,"GET",undefined,p.token);
   assert.equal(r.status,200);assert.ok(r.data.drawn);assert.ok(r.data.ticket);assert.ok(!r.data.tickets);
   assert.ok(!r.data.members.some(m=>m.tokenHash||m.publicKey||m.ticket||m.wish));
   const context=host.code+":"+r.data.me.id,secret=await decrypt(r.data.ticket,p.key,context);
   assert.notEqual(secret.recipient,r.data.me.name);
   names.push(r.data.me.name);receivers.push(secret.recipient);tickets.push({ticket:r.data.ticket,context});
  }
  assert.deepEqual([...receivers].sort(),[...names].sort());
  await assert.rejects(()=>decrypt(tickets[0].ticket,players[1].key,tickets[0].context));
  const stored=await store.read(host.code);
  assert.equal(Object.keys(stored.tickets).length,players.length);
  for(const t of Object.values(stored.tickets)){
   assert.deepEqual(Object.keys(t).sort(),["ciphertext","ephemeral","iv"]);assert.ok(!t.recipient);assert.ok(!t.ephemeral.d);
  }
  assert.equal((await call(path+"/profile","POST",{name:"changed"},players[1].token)).status,409);
  assert.equal((await call("/api/join","POST",{code:host.code,name:"Поздний",publicKey:(await keypair()).publicKey})).status,409);
 });
 test("Organizer can stay out of draw, removal revokes access",async()=>{
  const host=await create(false),path="/api/rooms/"+host.code;
  const players=await Promise.all(["a","b","c","d","e"].map(name=>join(host.code,name)));
  const last=players[4];
  assert.equal((await call(path+"/remove","POST",{id:last.room.me.id},players[0].token)).status,403);
  assert.equal((await call(path+"/remove","POST",{id:last.room.me.id},host.token)).status,200);
  assert.equal((await call(path,"GET",undefined,last.token)).status,401);
  const r=await call(path+"/draw","POST",{},host.token);
  assert.equal(r.status,200);assert.equal(r.data.ticket,null);assert.equal(r.data.me.playing,false);
  assert.equal(Object.keys((await store.read(host.code)).tickets).length,4);
 });
 test("22-character keys sign in on another device; encrypted backup and old keys remain private",async()=>{
  const hostKey=await makeShortAccount();
  assert.equal(hostKey.secret.length,22);
  assert.notEqual(hostKey.secret,hostKey.token);
  assert.equal(await shortToken(hostKey.secret),hostKey.token);
  const c=await call("/api/create","POST",{title:"Короткие ключи",name:"Хост",playing:true,publicKey:hostKey.publicKey,loginToken:hostKey.token,keyBackup:hostKey.keyBackup});
  assert.equal(c.status,201);
  const code=c.data.code,path="/api/rooms/"+code;
  const old=await join(code,"Старый ключ");
  const players=[hostKey];
  for(const name of ["Новый A","Новый B"]){
   const key=await makeShortAccount();
   const r=await call("/api/join","POST",{code,name,publicKey:key.publicKey,loginToken:key.token,keyBackup:key.keyBackup});
   assert.equal(r.status,201);players.push(key);
  }
  assert.equal((await call("/api/login","GET",undefined,"A".repeat(43))).status,401);
  assert.equal((await call("/api/login","GET",undefined,old.token)).status,401);
  assert.equal((await call(path,"GET",undefined,old.token)).status,200);
  assert.equal((await call(path+"/draw","POST",{},hostKey.token)).status,200);
  for(const p of players){
   const token=await shortToken(p.secret);
   const login=await call("/api/login","GET",undefined,token);
   assert.equal(login.status,200);assert.equal(login.data.room.code,code);
   assert.deepEqual(login.data.keyBackup,p.keyBackup);
   assert.ok(!login.data.room.members.some(m=>m.keyBackup||m.publicKey||m.tokenHash));
   const restored=await restoreShortAccount(p.secret,login.data.keyBackup);
   assert.deepEqual(restored.key,p.key);
   const privateKey=await crypto.subtle.importKey("jwk",restored.key,{name:"ECDH",namedCurve:"P-256"},false,["deriveKey"]);
   const secret=await decrypt(login.data.room.ticket,privateKey,code+":"+login.data.room.me.id);
   assert.notEqual(secret.recipient,login.data.room.me.name);
  }
  const stored=await store.read(code);
  const member=stored.members.find(m=>m.name==="Хост");
  assert.notEqual(member.tokenHash,hostKey.token);
  assert.ok(!JSON.stringify(member).includes(hostKey.secret));
  assert.ok(!JSON.stringify(member).includes(hostKey.key.d));
  await assert.rejects(()=>restoreShortAccount(players[1].secret,hostKey.keyBackup));
 });

}
