import fs from "node:fs/promises";
import {createRequire} from "node:module";
import {bindConverter,encode,decode,toSVG,fromSVG} from "./core.mjs";
const req=createRequire(import.meta.url);
const api=await bindConverter(await fs.readFile(new URL("./vendor/cvnss.cjs",import.meta.url)),req("./vendor/cvnss.cjs"));
const [cmd,a,b,c]=process.argv.slice(2);
try{
  let out,path;
  if(cmd==="encode"){out=await encode(await fs.readFile(b),a,api);path=c;}
  else if(cmd==="decode"){out=(await decode(await fs.readFile(a,"utf8"),api)).bytes;path=b;}
  else if(cmd==="to-svg"){out=await toSVG(await fs.readFile(a,"utf8"),api);path=b;}
  else if(cmd==="from-svg"){out=await fromSVG(await fs.readFile(a,"utf8"),api);path=b;}
  else throw Error("encode cqn|cvss|svg input output | decode input output | to-svg input output | from-svg input output");
  await fs.writeFile(path,out,{flag:"wx"});
}catch(e){console.error(e.message);process.exitCode=1;}
