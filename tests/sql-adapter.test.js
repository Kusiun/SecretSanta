// SQLite test double exercises every parameterized persistence statement and transaction path.
// Real MySQL locking, DDL and driver semantics are exercised by mysql.integration.js instead.
import {DatabaseSync} from "node:sqlite";
import {MySQLStore} from "../server/mysql-store.js";
import {runScenarios} from "./scenarios.js";
const db=new DatabaseSync(":memory:");
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE rooms(code TEXT PRIMARY KEY,title TEXT,budget TEXT,exchange_date TEXT,rules TEXT,drawn INTEGER,created_at TEXT);
CREATE TABLE participants(id TEXT PRIMARY KEY,room_code TEXT REFERENCES rooms(code) ON DELETE CASCADE,token_hash TEXT UNIQUE,name TEXT,wish TEXT,public_key TEXT,key_backup TEXT,is_organizer INTEGER,playing INTEGER,position_no INTEGER);
CREATE TABLE secret_tickets(participant_id TEXT PRIMARY KEY REFERENCES participants(id) ON DELETE CASCADE,envelope TEXT);`);
let tail=Promise.resolve();
const pool={async getConnection(){
 let unlock;const previous=tail;tail=new Promise(resolve=>unlock=resolve);await previous;
 return {
  async query(sql){if(!sql.startsWith("SET TRANSACTION"))throw new Error("Unrecognized SQL")},
  async beginTransaction(){db.exec("BEGIN")},
  async commit(){db.exec("COMMIT")},
  async rollback(){db.exec("ROLLBACK")},
  release(){unlock()},
  async execute(sql,args){
   const stmt=db.prepare(sql.replace(/ FOR UPDATE$/,""));
   if(/^SELECT/i.test(sql))return [stmt.all(...args),[]];
   try{return [stmt.run(...args),[]]}catch(e){if(/UNIQUE constraint/.test(e.message))e.code="ER_DUP_ENTRY";throw e}
  }
 }
}};
runScenarios(new MySQLStore(pool));
