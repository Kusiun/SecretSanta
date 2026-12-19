// Short secret: 128 random bits encoded as 22 case-sensitive Base64URL characters.
// The server receives a domain-separated token, never the secret or private key.
const enc = new TextEncoder();
const dec = new TextDecoder();
const salt = enc.encode("secret-santa/access-key/v2");
export function b64(a){
 return btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
}
export function unb64(s){
 return Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));
}
export function normalizeShortKey(value){
 const s=String(value||"").trim();
 if(!/^[A-Za-z0-9_-]{22}$/.test(s)||b64(unb64(s))!==s)
  throw new Error("Проверьте личный ключ: он должен содержать 22 символа. Регистр букв важен.");
 return s;
}
async function derive(secret){
 const canonical=normalizeShortKey(secret);
 const root=await crypto.subtle.importKey("raw",unb64(canonical),"HKDF",false,["deriveBits","deriveKey"]);
 const params=info=>({name:"HKDF",hash:"SHA-256",salt,info:enc.encode(info)});
 const token=b64(await crypto.subtle.deriveBits(params("authorization-token"),root,256));
 const backupKey=await crypto.subtle.deriveKey(params("private-key-backup"),root,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
 return {token,backupKey};
}
export async function makeShortAccount(){
 if(!globalThis.crypto?.subtle)throw new Error("Для безопасного входа откройте сайт через HTTPS.");
 const secret=b64(crypto.getRandomValues(new Uint8Array(16)));
 const k=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveKey"]);
 const publicKey=await crypto.subtle.exportKey("jwk",k.publicKey);
 const key=await crypto.subtle.exportKey("jwk",k.privateKey);
 const {token,backupKey}=await derive(secret);
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const ciphertext=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:enc.encode(token)},backupKey,enc.encode(JSON.stringify(key)));
 return {secret,token,key,publicKey,keyBackup:{v:1,iv:b64(iv),ciphertext:b64(ciphertext)}};
}
export async function shortToken(secret){
 return (await derive(secret)).token;
}
export async function restoreShortAccount(secret,backup){
 const canonical=normalizeShortKey(secret),{token,backupKey}=await derive(canonical);
 if(!backup||backup.v!==1)throw new Error("Зашифрованный ключ не найден.");
 try{
  const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(backup.iv),additionalData:enc.encode(token)},backupKey,unb64(backup.ciphertext));
  const key=JSON.parse(dec.decode(plain));
  await crypto.subtle.importKey("jwk",key,{name:"ECDH",namedCurve:"P-256"},false,["deriveKey"]);
  return {secret:canonical,token,key};
 }catch{throw new Error("Не удалось восстановить личный ключ. Проверьте код.")}
}
