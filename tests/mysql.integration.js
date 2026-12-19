// Use a dedicated test database, never an existing production room database.
import {after} from "node:test";
import mysql from "mysql2/promise";
import {readFile} from "node:fs/promises";
import {dbOptions} from "../server/config.js";
import {MySQLStore} from "../server/mysql-store.js";
import {runScenarios} from "./scenarios.js";
if(!process.env.MYSQL_TEST_DB_NAME)throw new Error("Set MYSQL_TEST_DB_NAME to a dedicated test database.");
if(process.env.MYSQL_TEST_DB_NAME===process.env.DB_NAME)throw new Error("MYSQL_TEST_DB_NAME must differ from DB_NAME.");
const pool=mysql.createPool({...dbOptions(),database:process.env.MYSQL_TEST_DB_NAME});
const schema=await readFile(new URL("../database/001_schema.sql",import.meta.url),"utf8");
for(const stmt of schema.replace(/^\s*--.*$/gm,"").split(";").map(s=>s.trim()).filter(Boolean))await pool.query(stmt);
const created=new Set();
after(async()=>{
 try{for(const code of created)await pool.execute("DELETE FROM rooms WHERE code=?",[code]);}
 finally{await pool.end()}
});
runScenarios(new MySQLStore(pool),created);
