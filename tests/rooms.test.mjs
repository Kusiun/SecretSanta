import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import worker from '../dist/server/index.js';
const sqlite=new DatabaseSync(':memory:');
sqlite.exec(readFileSync('drizzle/0000_rooms.sql','utf8'));
const DB={prepare(sql){return {bind(...args){const stmt=sqlite.prepare(sql);return {first:async()=>stmt.get(...args),run:async()=>({meta:{changes:Number(stmt.run(...args).changes)}})}}}}};
const env={DB};
const enc=new TextEncoder(),dec=new TextDecoder();
const bytes=s=>Buffer.from(s,'base64url');
async function call(path,method='GET',body,token){
 const headers={};if(body!==undefined)headers['Content-Type']='application/json';if(token)headers.Authorization='Bearer '+token;
 const r=await worker.fetch(new Request('https://example.test'+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body)}),env);
 return {status:r.status,data:await r.json()};
}
async function keypair(){
 const k=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveKey']);
 return {publicKey:await crypto.subtle.exportKey('jwk',k.publicKey),key:k.privateKey};
}
async function unpack(t,privateKey,context){
 const pub=await crypto.subtle.importKey('jwk',t.ephemeral,{name:'ECDH',namedCurve:'P-256'},false,[]);
 const key=await crypto.subtle.deriveKey({name:'ECDH',public:pub},privateKey,{name:'AES-GCM',length:256},false,['decrypt']);
 return JSON.parse(dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytes(t.iv),additionalData:enc.encode(context)},key,bytes(t.ciphertext))));
}
test('Closed rooms, personal access, organizer participates, sealed assignments, irreversible draw',async()=>{
 const names=['Организатор','Аня','Борис','Вика','Георгий','Даша'];
 const players=[];
 const k=await keypair();
 const r=await call('/api/create','POST',{title:'Секрет',name:names[0],wish:'Чай',playing:true,publicKey:k.publicKey,budget:'25 €',date:'2026-12-30'});
 assert.equal(r.status,201);const code=r.data.code;const path='/api/rooms/'+code;
 players.push({...r.data,key:k.key});
 assert.equal((await call(path)).status,401);
 assert.equal((await call(path,'GET',undefined,'A'.repeat(43))).status,401);
 assert.equal((await call(path+'/draw','POST',{},players[0].token)).status,400);
 for(let i=1;i<names.length;i++){
  const k=await keypair();
  const r=await call('/api/join','POST',{code,name:names[i],wish:'Wish '+i,publicKey:k.publicKey});
  assert.equal(r.status,201);players.push({...r.data,key:k.key});
 }
 const duplicate=await keypair();
 assert.equal((await call('/api/join','POST',{code,name:'  Аня ',publicKey:duplicate.publicKey})).status,409);
 assert.equal((await call(path+'/draw','POST',{},players[1].token)).status,403);
 assert.equal((await call(path+'/settings','POST',{title:'x',playing:true},players[1].token)).status,403);
 const a=await call(path+'/draw','POST',{},players[0].token);assert.equal(a.status,200);assert.equal(a.data.drawn,true);
 assert.ok(a.data.ticket);assert.ok(!a.data.tickets);assert.ok(!a.data.tokenHash);assert.ok(!a.data.members.some(x=>x.publicKey||x.tokenHash||x.ticket||x.wish));
 const all=[];let firstTicket;
 for(const p of players){
  const r=await call(path,'GET',undefined,p.token);
  assert.equal(r.status,200);assert.ok(r.data.ticket);assert.equal(r.data.members.length,names.length);
  const secret=await unpack(r.data.ticket,p.key,code+':'+r.data.me.id);
  assert.notEqual(secret.recipient,r.data.me.name);all.push(secret.recipient);
  if(!firstTicket){firstTicket=r.data.ticket;await assert.rejects(()=>unpack(firstTicket,players[1].key,code+':'+r.data.me.id))}
  else assert.notDeepEqual(firstTicket,r.data.ticket);
 }
 assert.equal(new Set(all).size,names.length);
 assert.deepEqual([...all].sort(),[...names].sort());
 const stored=JSON.parse(sqlite.prepare('SELECT data FROM rooms WHERE code=?').get(code).data);
 assert.equal(Object.keys(stored.tickets).length,players.length);
 for(const t of Object.values(stored.tickets)){assert.deepEqual(Object.keys(t).sort(),['ciphertext','ephemeral','iv']);assert.ok(!t.recipient);assert.ok(!t.ephemeral.d)}
 assert.equal((await call(path+'/draw','POST',{},players[0].token)).status,409);
 assert.equal((await call(path+'/profile','POST',{name:'changed'},players[1].token)).status,409);
 assert.equal((await call('/api/join','POST',{code,name:'Новая',publicKey:duplicate.publicKey})).status,409);
});
test('Nonplaying organizer, concurrent joins, removal and authorization',async()=>{
 const host=await keypair(),create=await call('/api/create','POST',{title:'Комната',name:'Хост',playing:false,publicKey:host.publicKey});
 const code=create.data.code,token=create.data.token,path='/api/rooms/'+code;
 const keys=await Promise.all(Array.from({length:5},()=>keypair()));
 const results=await Promise.all(keys.map((k,i)=>call('/api/join','POST',{code,name:'Player '+i,publicKey:k.publicKey})));
 assert.ok(results.every(x=>x.status===201));
 const last=results[4].data;
 assert.equal((await call(path+'/remove','POST',{id:last.room.me.id},results[0].data.token)).status,403);
 assert.equal((await call(path+'/remove','POST',{id:last.room.me.id},token)).status,200);
 assert.equal((await call(path,'GET',undefined,last.token)).status,401);
 const draw=await call(path+'/draw','POST',{},token);
 assert.equal(draw.status,200);assert.equal(draw.data.ticket,null);assert.equal(draw.data.me.playing,false);
 assert.equal(draw.data.members.length,5);
});
test('Static application and headers',async()=>{
 const r=await worker.fetch(new Request('https://example.test/'),env);assert.equal(r.status,200);assert.match(await r.text(),/Личный ключ/);
 for(const asset of ['/app.js','/style.css']){const r=await worker.fetch(new Request('https://example.test'+asset),env);assert.equal(r.status,200)}
});
