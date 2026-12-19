import mysql from "mysql2/promise";
import {readFile} from "node:fs/promises";
import {dbOptions} from "./config.js";
const db=await mysql.createConnection(dbOptions());
try{
 const schema=await readFile(new URL("../database/001_schema.sql",import.meta.url),"utf8");
 for(const statement of schema.replace(/^\s*--.*$/gm,"").split(";").map(s=>s.trim()).filter(Boolean))await db.query(statement);
 console.log("MySQL schema ready.");
}finally{await db.end()}
