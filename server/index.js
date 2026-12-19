import {createServer} from "node:http";
import {readFile} from "node:fs/promises";
import mysql from "mysql2/promise";
import {dbOptions} from "./config.js";
import {MySQLStore} from "./mysql-store.js";
import {handleApi} from "./api.js";

const assets=new Map();
for(const [name,type] of [["index.html","text/html; charset=utf-8"],["app.js","application/javascript; charset=utf-8"],["key-tools.js","application/javascript; charset=utf-8"],["style.css","text/css; charset=utf-8"]]){
 assets.set("/"+name,{content:await readFile(new URL("../web/"+name,import.meta.url)),type});
}
const pool=mysql.createPool(dbOptions());
const store=new MySQLStore(pool);
const security={"X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"};
const maxBody=16*1024;
function send(res,status,value,headers={}){
 res.writeHead(status,{...security,...headers});res.end(value);
}
const json=(res,status,value)=>send(res,status,JSON.stringify(value),{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"});
const server=createServer(async(req,res)=>{
 try{
  const url=new URL(req.url,"http://local.invalid");
  if(url.pathname==="/healthz"){
   try{await store.health();return json(res,200,{ok:true})}catch{return json(res,503,{ok:false})}
  }
  if(url.pathname.startsWith("/api/")){
   let chunks=[],size=0;
   if(req.method!=="GET"&&req.method!=="HEAD"){
    for await(const part of req){
     size+=part.length;
     if(size>maxBody){json(res,413,{error:"Слишком большой запрос."});return}
     chunks.push(part);
    }
   }
   const httpReq=new Request(url,{method:req.method,headers:req.headers,
    ...(req.method==="GET"||req.method==="HEAD"?{}:{body:Buffer.concat(chunks)})});
   const response=await handleApi(httpReq,store),headers=Object.fromEntries(response.headers);
   return send(res,response.status,Buffer.from(await response.arrayBuffer()),headers);
  }
  if(req.method!=="GET"&&req.method!=="HEAD")return send(res,405,"Method not allowed");
  const asset=assets.get(url.pathname==="/"?"/index.html":url.pathname);
  if(!asset)return send(res,404,"Not found");
  return send(res,200,req.method==="HEAD"?undefined:asset.content,{"Content-Type":asset.type,"Cache-Control":"no-cache"});
 }catch(e){console.error("HTTP error",e?.code||e?.name||"Error");if(!res.headersSent)json(res,500,{error:"Сервер временно недоступен."});else res.end()}
});
const port=Number(process.env.PORT||8080),host=process.env.HOST||"127.0.0.1";
server.requestTimeout=20000;server.headersTimeout=10000;
await store.health();
server.listen(port,host,()=>console.log("Secret Santa server listening on "+host+":"+port));
for(const signal of ["SIGINT","SIGTERM"])process.on(signal,()=>server.close(async()=>{await pool.end();process.exit(0)}));
