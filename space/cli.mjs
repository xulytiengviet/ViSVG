import fs from "node:fs/promises";
import {createRequire} from "node:module";
import {bindConverter} from "../core.mjs";
import {ingest,verify,exportJSON,exportSVG,exportGeoJSON,importSVG,importGeoJSON,exportTrit,agentView} from "./space.mjs";
const req=createRequire(import.meta.url);
const api=await bindConverter(await fs.readFile(new URL("../vendor/cvnss.cjs",import.meta.url)),req("../vendor/cvnss.cjs"));
const [cmd,a,b,c,d]=process.argv.slice(2);
try{
 let out,path;
 if(cmd==="ingest"){out=await exportJSON(await ingest(await fs.readFile(c),{mode:a,media:b},api),api);path=d;}
 else if(cmd==="restore"){out=await verify(JSON.parse(await fs.readFile(a,"utf8")),api);path=b;}
 else if(cmd==="export"){const ir=JSON.parse(await fs.readFile(b,"utf8"));const f={svg:exportSVG,json:exportJSON,geojson:exportGeoJSON,trit:exportTrit,agent:agentView}[a];if(!f)throw Error("format");const v=await f(ir,api);out=typeof v==="string"?v:JSON.stringify(v);path=c;}
 else if(cmd==="import"){const s=await fs.readFile(b,"utf8");out=await exportJSON(a==="svg"?await importSVG(s,api):a==="geojson"?await importGeoJSON(s,api):JSON.parse(s),api);path=c;}
 else throw Error("ingest MODE MIME INPUT IR | export svg|json|geojson|trit|agent IR OUTPUT | import svg|geojson|json INPUT IR | restore IR OUTPUT");
 await fs.writeFile(path,out,{flag:"wx"});
}catch(e){console.error(e.message);process.exitCode=1;}
