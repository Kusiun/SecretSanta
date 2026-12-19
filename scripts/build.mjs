import {readFile,mkdir,writeFile,rm,copyFile} from 'node:fs/promises';
const assets={};
for(const [filename,type] of [['index.html','text/html; charset=utf-8'],['style.css','text/css; charset=utf-8'],['app.js','application/javascript; charset=utf-8']]){
 assets['/'+filename]={body:await readFile('web/'+filename,'utf8'),type};
}
await rm('dist',{recursive:true,force:true});
await mkdir('dist/server',{recursive:true});
await mkdir('dist/.openai',{recursive:true});
await copyFile('.openai/hosting.json','dist/.openai/hosting.json').catch(()=>writeFile('dist/.openai/hosting.json',JSON.stringify({d1:'DB',r2:null})));
await writeFile('dist/server/index.js','const ASSETS = '+JSON.stringify(assets)+';\n'+await readFile('worker/index.js','utf8'));
console.log('Built Worker with embedded frontend.');
