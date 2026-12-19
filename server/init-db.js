import mysql from "mysql2/promise";
import {readFile} from "node:fs/promises";
import {dbOptions} from "./config.js";
const db=await mysql.createConnection(dbOptions());
try{
 const schema=await readFile(new URL("../database/001_schema.sql",import.meta.url),"utf8");
 for(const statement of schema.replace(/^\s*--.*$/gm,"").split(";").map(s=>s.trim()).filter(Boolean))await db.query(statement);
 // Non-destructive migration for installations created before short keys.
 const [columns]=await db.execute("SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='participants' AND COLUMN_NAME='key_backup'");
 if(Number(columns[0].n)===0){
  try{await db.query("ALTER TABLE participants ADD COLUMN key_backup JSON NULL AFTER public_key")}
  catch(e){if(e.code!=="ER_DUP_FIELDNAME")throw e}
 }
 console.log("MySQL schema ready (short-key support).");
}finally{await db.end()}
