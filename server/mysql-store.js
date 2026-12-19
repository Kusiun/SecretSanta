// The only persistence layer used in production. All statements are parameterized.
const json = value => typeof value === "string" ? JSON.parse(value) : Buffer.isBuffer(value) ? JSON.parse(value.toString("utf8")) : value;
const mysqlDateTime = value => value.replace("T"," ").replace("Z","");
const isoDateTime = value => value instanceof Date ? value.toISOString() : new Date(String(value).replace(" ","T")+"Z").toISOString();
const bool = v => Boolean(Number(v));
const roomArgs = r => [r.title,r.budget,r.date||null,r.rules,r.drawn?1:0];
const participantArgs = (p,index) => [p.tokenHash,p.name,p.wish,JSON.stringify(p.publicKey),p.keyBackup?JSON.stringify(p.keyBackup):null,p.organizer?1:0,p.playing?1:0,index];

export class MySQLStore {
 constructor(pool){this.pool=pool}
 async transaction(fn,{consistent=false}={}){
  const c=await this.pool.getConnection();
  let active=false;
  try{
   if(consistent)await c.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
   await c.beginTransaction();active=true;
   const result=await fn(c);
   await c.commit();active=false;
   return result;
  }catch(e){if(active)try{await c.rollback()}catch{};throw e}
  finally{c.release()}
 }
 async readRoom(c,code,lock=false){
  const [rooms]=await c.execute("SELECT code,title,budget,exchange_date,rules,created_at,drawn FROM rooms WHERE code=?"+(lock?" FOR UPDATE":""),[code]);
  if(!rooms.length)return null;
  const r=rooms[0];
  const [rows]=await c.execute("SELECT id,token_hash,name,wish,public_key,key_backup,is_organizer,playing FROM participants WHERE room_code=? ORDER BY position_no,id",[code]);
  const [tickets]=await c.execute("SELECT t.participant_id,t.envelope FROM secret_tickets t JOIN participants p ON p.id=t.participant_id WHERE p.room_code=?",[code]);
  return {code:r.code,title:r.title,budget:r.budget,date:r.exchange_date?String(r.exchange_date).slice(0,10):"",rules:r.rules,createdAt:isoDateTime(r.created_at),drawn:bool(r.drawn),
   members:rows.map(p=>({id:p.id,tokenHash:p.token_hash,name:p.name,wish:p.wish,publicKey:json(p.public_key),keyBackup:p.key_backup?json(p.key_backup):null,organizer:bool(p.is_organizer),playing:bool(p.playing)})),
   tickets:Object.fromEntries(tickets.map(t=>[t.participant_id,json(t.envelope)]))};
 }
 async read(code){return this.transaction(c=>this.readRoom(c,code),{consistent:true})}
 async findByTokenHash(tokenHash){
  return this.transaction(async c=>{
   const [rows]=await c.execute("SELECT room_code FROM participants WHERE token_hash=?",[tokenHash]);
   if(!rows.length)return null;
   const room=await this.readRoom(c,rows[0].room_code);
   if(!room)return null;
   const me=room.members.find(p=>p.tokenHash===tokenHash);
   return me?{room,me}:null;
  },{consistent:true})
 }
 async insertMember(c,code,p,index){
  await c.execute("INSERT INTO participants(id,room_code,token_hash,name,wish,public_key,key_backup,is_organizer,playing,position_no) VALUES(?,?,?,?,?,?,?,?,?,?)",[p.id,code,...participantArgs(p,index)]);
 }
 async create(room){
  try{
   return await this.transaction(async c=>{
    await c.execute("INSERT INTO rooms(code,title,budget,exchange_date,rules,drawn,created_at) VALUES(?,?,?,?,?,?,?)",[room.code,...roomArgs(room),mysqlDateTime(room.createdAt)]);
    for(let i=0;i<room.members.length;i++)await this.insertMember(c,room.code,room.members[i],i);
    return true;
   })
  }catch(e){if(e.code==="ER_DUP_ENTRY")return false;throw e}
 }
 async change(code,fn){
  return this.transaction(async c=>{
   // Every writer acquires the same room row lock before touching participants or tickets.
   const room=await this.readRoom(c,code,true);
   if(!room)return null;
   const priorIds=new Set(room.members.map(p=>p.id)),priorDrawn=room.drawn;
   const result=await fn(room);
   const ids=new Set(room.members.map(p=>p.id));
   await c.execute("UPDATE rooms SET title=?,budget=?,exchange_date=?,rules=?,drawn=? WHERE code=?",[...roomArgs(room),code]);
   for(const id of priorIds)if(!ids.has(id))await c.execute("DELETE FROM participants WHERE id=? AND room_code=?",[id,code]);
   for(let i=0;i<room.members.length;i++){
    const p=room.members[i];
    if(priorIds.has(p.id))await c.execute("UPDATE participants SET token_hash=?,name=?,wish=?,public_key=?,key_backup=?,is_organizer=?,playing=?,position_no=? WHERE id=? AND room_code=?",[...participantArgs(p,i),p.id,code]);
    else await this.insertMember(c,code,p,i);
   }
   if(!priorDrawn&&room.drawn){
    for(const [id,envelope] of Object.entries(room.tickets)){
     if(!ids.has(id))throw new Error("Ticket without participant");
     await c.execute("INSERT INTO secret_tickets(participant_id,envelope) VALUES(?,?)",[id,JSON.stringify(envelope)]);
    }
   }
   return result;
  },{consistent:true})
 }
 async health(){await this.pool.execute("SELECT 1")}
}
