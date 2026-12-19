import {readFileSync} from "node:fs";
export function dbOptions(){
 const env=process.env;
 const required=["DB_HOST","DB_USER","DB_PASSWORD","DB_NAME"];
 for(const k of required)if(!env[k])throw new Error("Missing environment variable "+k);
 const port=Number(env.DB_PORT||3306);
 if(!Number.isInteger(port)||port<1||port>65535)throw new Error("Invalid DB_PORT");
 return {host:env.DB_HOST,port,user:env.DB_USER,password:env.DB_PASSWORD,database:env.DB_NAME,
  allowPublicKeyRetrieval:Boolean(env.RAILWAY_PROJECT_ID)&&env.DB_HOST.endsWith(".railway.internal"),
  charset:"utf8mb4",timezone:"Z",dateStrings:true,waitForConnections:true,connectionLimit:10,queueLimit:100,
  ...(env.DB_SSL==="true"?{ssl:{rejectUnauthorized:true,...(env.DB_SSL_CA_PATH?{ca:readFileSync(env.DB_SSL_CA_PATH,"utf8")}:{})}}:{})};
}
