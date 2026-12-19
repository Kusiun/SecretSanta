"use strict";
import {makeShortAccount,normalizeShortKey,shortToken,restoreShortAccount} from "./key-tools.js";
const $=id=>document.getElementById(id);
const enc=new TextEncoder(),dec=new TextDecoder();
const STORAGE="secret-santa.account.v2";
let account=null,room=null,revealed=false,busy=false,poll=null,toastTimer=null,storageWarning=false,epoch=0;
function b64(a){return btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"")}
function unb64(s){return Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0))}
function pack(a){return a.secret||"SS1."+b64(enc.encode(JSON.stringify(a)))}
function unpack(s){
 try{
  if(!s.startsWith("SS1.")||s.length>2000)throw 0;
  const a=JSON.parse(dec.decode(unb64(s.slice(4)))),k=a.key;
  if(!/^[A-HJ-NP-Z2-9]{10}$/.test(a.code)||!/^[-_A-Za-z0-9]{43}$/.test(a.token)||!k||k.kty!=="EC"||k.crv!=="P-256"||!["x","y","d"].every(p=>/^[-_A-Za-z0-9]{43}$/.test(k[p])))throw 0;
  return {code:a.code,token:a.token,key:{kty:"EC",crv:"P-256",x:k.x,y:k.y,d:k.d,ext:true,key_ops:["deriveKey"]}};
 }catch{throw new Error("Проверьте личный ключ. Он начинается с SS1.")}
}
async function revealTicket(t){
 const own=await crypto.subtle.importKey("jwk",account.key,{name:"ECDH",namedCurve:"P-256"},false,["deriveKey"]);
 const pub=await crypto.subtle.importKey("jwk",t.ephemeral,{name:"ECDH",namedCurve:"P-256"},false,[]);
 const key=await crypto.subtle.deriveKey({name:"ECDH",public:pub},own,{name:"AES-GCM",length:256},false,["decrypt"]);
 const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(t.iv),additionalData:enc.encode(room.code+":"+room.me.id)},key,unb64(t.ciphertext));
 return JSON.parse(dec.decode(plain));
}
function toast(message){$("toast").textContent=message;$("toast").hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$("toast").hidden=true,3600)}
function err(id,message){const x=$(id);x.hidden=!message;x.textContent=message||""}
function showTab(tab){
 for(const name of ["create","join","login"]){$("tab-"+name).classList.toggle("active",name===tab);$("tab-"+name).setAttribute("aria-selected",String(name===tab));$(name+"-panel").hidden=name!==tab}
 err("auth-error","");
}
for(const name of ["create","join","login"])$("tab-"+name).addEventListener("click",()=>showTab(name));
function normalizeCode(s){return s.toUpperCase().replace(/[\s-]/g,"")}
function formValues(form){return Object.fromEntries(new FormData(form))}
async function api(path,method="GET",body=null,credential=account){
 const headers={Accept:"application/json"};
 if(credential)headers.Authorization="Bearer "+credential.token;
 if(body!==null)headers["Content-Type"]="application/json";
 let response;
 try{response=await fetch(path,{method,headers,body:body===null?undefined:JSON.stringify(body),cache:"no-store"})}catch{throw new Error("Не удалось подключиться к серверу. Проверьте интернет.")}
 let data;try{data=await response.json()}catch{throw new Error("Сервер временно недоступен.")}
 if(!response.ok){const e=new Error(data?.error||"Ошибка сервера.");e.status=response.status;throw e}
 return data;
}
function saveAccount(){
 try{localStorage.setItem(STORAGE,pack(account));localStorage.setItem(STORAGE+".room",account.code)}catch{storageWarning=true;toast("Автоматическое сохранение недоступно. Скачайте личный ключ.")}
}
function removeAccount(){try{localStorage.removeItem(STORAGE);localStorage.removeItem(STORAGE+".room")}catch{}}
function enter(a,r,created=false){
 account=a;room=r;revealed=false;saveAccount();
 $("landing").hidden=true;$("dashboard").hidden=false;$("logout").hidden=false;
 render(true);if(poll)clearInterval(poll);
 poll=setInterval(()=>{if(!document.hidden&&!busy)refresh(false)},10000);
 if(created){$("key-preview").textContent=pack(account);$("key-preview").hidden=!account.secret;$("key-dialog").showModal()}
 window.scrollTo({top:0});
}
function exit(){
 account=null;room=null;revealed=false;clearInterval(poll);removeAccount();
 $("dashboard").hidden=true;$("landing").hidden=false;$("logout").hidden=true;
 $("recipient").textContent="";$("recipient-wish").textContent="";$("login-form").elements.key.value="";
 showTab("login");
}
async function run(button,errorId,fn){
 if(busy)return;busy=true;epoch++;button.disabled=true;button.setAttribute("aria-busy","true");err(errorId,"");
 try{await fn()}catch(e){err(errorId,e.message||"Произошла ошибка.")}finally{busy=false;button.disabled=false;button.removeAttribute("aria-busy");if(room)render(false)}
}
$("create-form").addEventListener("submit",e=>{
 e.preventDefault();const f=e.currentTarget,button=f.querySelector("button");
 run(button,"auth-error",async()=>{const form=formValues(f),k=await makeShortAccount();
  const result=await api("/api/create","POST",{...form,playing:f.elements.playing.checked,publicKey:k.publicKey,loginToken:k.token,keyBackup:k.keyBackup},null);
  enter({code:result.code,token:result.token,key:k.key,secret:k.secret},result.room,true);
 });
});
$("join-form").addEventListener("submit",e=>{
 e.preventDefault();const f=e.currentTarget,button=f.querySelector("button");
 run(button,"auth-error",async()=>{const form=formValues(f),k=await makeShortAccount();
  const result=await api("/api/join","POST",{...form,code:normalizeCode(form.code),publicKey:k.publicKey,loginToken:k.token,keyBackup:k.keyBackup},null);
  enter({code:result.code,token:result.token,key:k.key,secret:k.secret},result.room,true);
 });
});
async function login(s){
 const value=s.trim();
 if(value.startsWith("SS1.")){
  const a=unpack(value);
  await crypto.subtle.importKey("jwk",a.key,{name:"ECDH",namedCurve:"P-256"},false,["deriveKey"]);
  const r=await api("/api/rooms/"+a.code,"GET",null,a);
  enter(a,r);
 }else{
  const secret=normalizeShortKey(value),token=await shortToken(secret);
  const result=await api("/api/login","GET",null,{token});
  const a=await restoreShortAccount(secret,result.keyBackup);
  enter({...a,code:result.room.code},result.room);
 }
}
$("login-form").addEventListener("submit",e=>{e.preventDefault();run(e.currentTarget.querySelector("button"),"auth-error",()=>login(e.currentTarget.elements.key.value))});
$("key-file").addEventListener("change",async e=>{const f=e.target.files[0];if(!f)return;if(f.size>4000){err("auth-error","Это не файл личного ключа.");return}$("login-form").elements.key.value=(await f.text()).trim();e.target.value=""});
function row(tag,cls,content){const x=document.createElement(tag);if(cls)x.className=cls;if(content!==undefined)x.textContent=content;return x}
function fill(form,fields){for(const [k,v] of Object.entries(fields)){if(!form.elements[k])continue;if(typeof v==="boolean")form.elements[k].checked=v;else form.elements[k].value=v||""}}
function formFocused(form){return form.contains(document.activeElement)}
function render(force){
 if(!room)return;
 $("room-title").textContent=room.title;$("greeting").textContent="Привет, "+room.me.name+"! "+(room.drawn?"Обмен подарками начался.":"Собираем компанию для обмена подарками.");
 $("role-label").textContent=room.me.organizer?"КАБИНЕТ ОРГАНИЗАТОРА":"КАБИНЕТ УЧАСТНИКА";
 $("room-status").textContent=room.drawn?"Жеребьёвка завершена":"Сбор участников";$("room-status").classList.toggle("finished",room.drawn);
 $("room-code").textContent=room.code;$("invite-description").textContent=room.drawn?"Вступление закрыто после жеребьёвки.":"Отправьте друзьям код или ссылку.";
 $("copy-invite").disabled=room.drawn;$("copy-code").disabled=room.drawn;
 const roster=$("roster");roster.replaceChildren();
 const playing=room.members.filter(p=>p.playing).length;
 $("count").textContent=playing+" / 60";
 for(const p of room.members){
  const r=row("div","roster-row"),avatar=row("span","avatar",p.name[0].toUpperCase()),name=row("div","roster-name",p.name+(p.id===room.me.id?" (вы)":""));
  r.append(avatar,name);
  if(p.organizer)r.append(row("span","role-chip owner","Организатор"));
  if(!p.playing)r.append(row("span","role-chip","Не играет"));
  if(room.me.organizer&&!room.drawn&&p.id!==room.me.id){
   const b=row("button","icon-button","×");b.type="button";b.setAttribute("aria-label","Удалить "+p.name);b.addEventListener("click",()=>{if(confirm("Удалить "+p.name+" из комнаты?"))run(b,"dash-error",async()=>{room=await api("/api/rooms/"+room.code+"/remove","POST",{id:p.id});render(true)})});r.append(b);
  }roster.append(r);
 }
 $("draw").hidden=!room.me.organizer||room.drawn;$("draw").disabled=busy||playing<4;
 $("draw-hint").textContent=room.drawn?"Назначения скрыты от всех, кроме соответствующих участников.":playing<4?"Для запуска нужно ещё "+(4-playing)+" игрока.":"Все готово. После жеребьёвки состав комнаты менять нельзя.";
 $("waiting-secret").hidden=room.drawn||!room.me.playing;$("non-player").hidden=room.me.playing;
 $("ready-secret").hidden=!room.drawn||!room.me.playing||!room.ticket;
 $("secret-subtitle").textContent=!room.me.playing?"Вы не участвуете в этой игре.":room.drawn?"Только вы можете открыть свой результат.":"Результат появится после жеребьёвки.";
 $("reveal").hidden=revealed;$("revealed").hidden=!revealed;
 $("settings-card").hidden=!room.me.organizer||room.drawn;
 const settings=$("settings-form"),profile=$("profile-form");
 if(force||!settings.dataset.loaded){fill(settings,{title:room.title,budget:room.budget,date:room.date,rules:room.rules,playing:room.me.playing});settings.dataset.loaded="1"}
 if(force||!profile.dataset.loaded){fill(profile,{name:room.me.name,wish:room.me.wish});profile.dataset.loaded="1"}
 for(const element of [profile.elements.name,profile.elements.wish,$("profile-save")])element.disabled=room.drawn;
 const d=$("game-details");d.replaceChildren();
 for(const [label,value] of [["Бюджет",room.budget||"Не указан"],["Дата обмена",room.date?new Intl.DateTimeFormat("ru",{dateStyle:"long"}).format(new Date(room.date+"T12:00:00")):"Не указана"],["Правила",room.rules||"Без дополнительных правил"]]){
  const item=row("div","game-detail");item.append(row("span",null,label),row("p",null,value));d.append(item);
 }
}
async function refresh(manual=true){
 if(!account||!room||busy)return;
 const active=account,currentEpoch=epoch;
 try{const r=await api("/api/rooms/"+account.code);if(account!==active||epoch!==currentEpoch||busy)return;room=r;render(false);if(manual)toast("Комната обновлена.")}
 catch(e){if(account!==active||epoch!==currentEpoch||busy)return;if(e.status===401){exit();err("auth-error",e.message)}else if(manual)err("dash-error",e.message)}
}
$("refresh").addEventListener("click",()=>refresh(true));
$("profile-form").addEventListener("submit",e=>{e.preventDefault();const f=e.currentTarget;run($("profile-save"),"dash-error",async()=>{room=await api("/api/rooms/"+room.code+"/profile","POST",formValues(f));render(true);toast("Профиль сохранён.")})});
$("settings-form").addEventListener("submit",e=>{e.preventDefault();const f=e.currentTarget;run(f.querySelector("button"),"dash-error",async()=>{room=await api("/api/rooms/"+room.code+"/settings","POST",{...formValues(f),playing:f.elements.playing.checked});render(true);toast("Настройки сохранены.")})});
$("draw").addEventListener("click",()=>{if(!confirm("Провести жеребьёвку? После этого нельзя менять состав, пожелания или повторять распределение."))return;run($("draw"),"dash-error",async()=>{room=await api("/api/rooms/"+room.code+"/draw","POST",{});render(true);toast("Жеребьёвка завершена! Каждый может открыть свой секрет.")})});
$("reveal").addEventListener("click",async()=>{
 const b=$("reveal");b.disabled=true;err("dash-error","");
 try{const t=await revealTicket(room.ticket);$("recipient").textContent=t.recipient;$("recipient-wish").textContent=t.wish;$("wish-box").hidden=!t.wish;revealed=true;render(false)}
 catch{err("dash-error","Не удалось расшифровать секрет. Проверьте, что вы вошли с исходным личным ключом.")}
 finally{b.disabled=false}
});
$("hide-secret").addEventListener("click",()=>{revealed=false;$("recipient").textContent="";$("recipient-wish").textContent="";render(false)});
async function copy(s,message){try{await navigator.clipboard.writeText(s);toast(message)}catch{window.prompt("Скопируйте текст:",s)}}
$("copy-code").addEventListener("click",()=>copy(room.code,"Код комнаты скопирован."));
$("copy-invite").addEventListener("click",()=>{const u=new URL(location.origin+"/");u.searchParams.set("join",room.code);copy(u.href,"Приглашение скопировано.")});
function downloadKey(){
 const blob=new Blob([pack(account)],{type:"text/plain;charset=utf-8"}),u=URL.createObjectURL(blob),a=document.createElement("a");
 a.href=u;a.download="secret-santa-"+account.code+"-key.txt";a.click();setTimeout(()=>URL.revokeObjectURL(u),1500);toast("Личный ключ подготовлен к скачиванию.");
}
for(const id of ["download-key","download-key-new"])$(id).addEventListener("click",downloadKey);
for(const id of ["copy-key","copy-key-new"])$(id).addEventListener("click",()=>copy(pack(account),"Личный ключ скопирован. Не передавайте его другим."));
$("key-done").addEventListener("click",()=>$("key-dialog").close());
$("key-close").addEventListener("click",()=>$("key-dialog").close());
$("logout").addEventListener("click",()=>{if(confirm("Выйти из кабинета? Убедитесь, что сохранили личный ключ для повторного входа."))exit()});
$("help-open").addEventListener("click",()=>$("help-dialog").showModal());
$("help-close").addEventListener("click",()=>$("help-dialog").close());
$("help-done").addEventListener("click",()=>$("help-dialog").close());
(async()=>{
 const join=new URLSearchParams(location.search).get("join");
 if(join){showTab("join");$("join-form").elements.code.value=normalizeCode(join).slice(0,14)}
 let stored;try{stored=localStorage.getItem(STORAGE)}catch{}
 if(stored){
  try{const savedRoom=stored.startsWith("SS1.")?unpack(stored).code:localStorage.getItem(STORAGE+".room");if(!join||normalizeCode(join)===savedRoom){await login(stored);return}toast("Есть сохранённый кабинет. Сохраните его ключ, прежде чем вступать в новую комнату.")}
  catch(e){if(e.status===401)removeAccount();err("auth-error","Автоматический вход не выполнен: "+e.message)}
 }
})();
