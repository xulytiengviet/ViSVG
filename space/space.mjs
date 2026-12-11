import {b27,unb27,sha,MAX,PIN} from "../core.mjs";
import {ABI,idToTrits,tritsToId,pack5,unpack5} from "../vendor/trit.mjs";
export const SCHEMA="visvg.space/1";
const te=new TextEncoder(),td=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
const check=(v,m)=>{if(!v)throw Error(m)};
const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
const hex=b=>Array.from(b,v=>v.toString(16).padStart(2,"0")).join("");
const unhex=s=>{check(typeof s==="string"&&s.length%2===0&&/^[0-9a-f]*$/.test(s),"hex");return Uint8Array.from(s.match(/../g)||[],x=>parseInt(x,16))};
const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&apos;"}[c])).replace(/[\u0000-\u001f\uFFFE\uFFFF]/g," ");
const ptr=s=>s.replace(/~/g,"~0").replace(/\//g,"~1");
const methods={cqn:"fromCqn",cvn:"fromCvn",cvss:"fromCvss"};
const mediaOK=s=>typeof s==="string"&&/^[a-z0-9][a-z0-9.+-]*\/[a-z0-9][a-z0-9.+-]*$/i.test(s);
const modes=["opaque","cqn","cvn","cvss","json","geojson","svg"];
const maxNodes=10000, maxText=16000;
function lang(text,mode,api,location){
 check(typeof text==="string"&&text.length<=maxText&&td.decode(te.encode(text))===text,"text bound/unicode");
 const v=api[methods[mode]](text);
 check(["cqn","cvn","cvss"].every(k=>typeof v[k]==="string"),"oracle output");
 const canonical=api.fromCvss(v.cvss).cqn;
 return {location,mode,source:text,cqn:v.cqn,cvn:v.cvn,cvss:v.cvss,canonicalCqn:canonical,canonicalMatchesSource:mode==="cqn"?canonical===text:null,confidence:"projection-not-label"};
}
function position(p){check(Array.isArray(p)&&[2,3].includes(p.length)&&p.every(Number.isFinite)&&p[0]>=-180&&p[0]<=180&&p[1]>=-90&&p[1]<=90,"WGS84 position");return p;}
function geom(g){
 if(g===null)return null;
 check(g&&typeof g==="object"&&!Array.isArray(g),"geometry");
 if(g.type==="Point")return {type:g.type,coordinates:position(g.coordinates)};
 if(g.type==="MultiPoint"||g.type==="LineString"){
  check(Array.isArray(g.coordinates)&&g.coordinates.length>=(g.type==="LineString"?2:1),"coordinate list");
  return {type:g.type,coordinates:g.coordinates.map(position)};
 }
 throw Error("unsupported geometry profile: "+g.type);
}
function geo(j){
 check(j?.type==="FeatureCollection"&&Array.isArray(j.features)&&j.features.length<=maxNodes&&!Object.hasOwn(j,"crs"),"GeoJSON FeatureCollection WGS84 required");
 return j.features.map(f=>{
  check(f?.type==="Feature"&&Object.hasOwn(f,"geometry")&&(f.properties===null||(f.properties&&typeof f.properties==="object"&&!Array.isArray(f.properties)))&&!Object.hasOwn(f,"crs"),"feature");
  const o={type:"Feature",geometry:geom(f.geometry),properties:f.properties};
  if(Object.hasOwn(f,"id")){check(typeof f.id==="string"||Number.isFinite(f.id),"feature id");o.id=f.id;}
  return o;
 });
}
function strings(j,api){
 let count=0;const out=[];
 function walk(v,p,depth){
  check(++count<=maxNodes&&depth<=64,"JSON structure limit");
  if(typeof v==="string"){out.push(lang(v,"cqn",api,{pointer:p}));return;}
  if(typeof v==="number"){check(Number.isFinite(v),"number overflow");return;}
  if(v&&typeof v==="object")for(const k of Object.keys(v).sort())walk(v[k],p+"/"+ptr(k),depth+1);
 }
 walk(j,"",0);return out;
}
export async function ingest(bytes,{media="application/octet-stream",mode="opaque"}={},api){
 check(bytes instanceof Uint8Array&&bytes.length<=MAX&&mediaOK(media)&&modes.includes(mode),"source profile");
 check(api?.VERSION==="5.0.0-audit-safe","verified converter required");
 let language=[],features=[],status="opaque",warnings=[];
 if(["cqn","cvn","cvss"].includes(mode)){language=[lang(td.decode(bytes),mode,api,{byteStart:0,byteEnd:bytes.length})];status="text-projection";}
 if(mode==="json"||mode==="geojson"){
  const j=JSON.parse(td.decode(bytes));language=strings(j,api);status="json-projection";
  if(mode==="geojson"){features=geo(j);status="geojson-wgs84-profile";}
  warnings.push("JSON parsed values are projections; original bytes preserve numeric lexemes, duplicate keys and formatting.");
 }
 if(mode==="svg")warnings.push("SVG preserved as opaque bytes; no XML execution or scene inference.");
 if(mode==="opaque")warnings.push("No semantic adapter; raw preservation only.");
 return {schema:SCHEMA,core:{converter:PIN,ecosystem:"cvnss.ecosystem/1",trit:ABI,transport:"visvg.byte27/1"},source:{media,mode,length:bytes.length,sha256:await sha(bytes),payload:b27(bytes)},domains:{language,geometry:[],space:features,time:[],audio:[],semantics:[],behavior:[],knowledge:[],provenance:{status,warnings}},training:{eligible:false,reason:"requires rights, annotation review and model-specific ABI; raw payload is not a training sequence"}};
}
export async function verify(ir,api){
 check(ir?.schema===SCHEMA&&ir.source,"IR schema");
 const b=unb27(ir.source.payload);
 check(await sha(b)===ir.source.sha256&&b.length===ir.source.length,"source integrity");
 const rebuilt=await ingest(b,{media:ir.source.media,mode:ir.source.mode},api);
 check(JSON.stringify(rebuilt)===JSON.stringify(ir),"IR projection mismatch");
 return b;
}
export async function exportJSON(ir,api){await verify(ir,api);return JSON.stringify(ir);}
export async function exportGeoJSON(ir,api){
 await verify(ir,api);
 // RFC 7946 foreign member carries exact IR. Empty collection is NOT invented location.
 return JSON.stringify({type:"FeatureCollection",features:ir.domains.space,visvg:ir});
}
export async function importGeoJSON(s,api){
 const j=JSON.parse(s);await verify(j.visvg,api);
 check(await exportGeoJSON(j.visvg,api)===s,"noncanonical or changed GeoJSON carrier");return j.visvg;
}
function view(ir){
 const title=esc(ir.domains.language[0]?.cqn.slice(0,110)||("Nguon "+ir.source.media));
 let g="";
 for(const f of ir.domains.space){
  const o=f.geometry;if(!o)continue;
  const xy=p=>[(p[0]+180)*2,(90-p[1])*2];
  if(o.type==="Point"||o.type==="MultiPoint"){for(const p of o.type==="Point"?[o.coordinates]:o.coordinates){const [x,y]=xy(p);g+='<circle cx="'+x+'" cy="'+(y+80)+'" r="3" fill="#2563eb"/>';}}
  else if(o.type==="LineString")g+='<polyline points="'+o.coordinates.map(p=>{const [x,y]=xy(p);return x+","+(y+80)}).join(" ")+'" fill="none" stroke="#2563eb"/>';
 }
 return '<rect width="720" height="470" fill="white"/><text x="12" y="25" font-size="16" fill="#111">ViSVG / '+esc(ir.domains.provenance.status)+'</text><text x="12" y="52" font-size="14" fill="#111">'+title+'</text>'+g;
}
export async function exportSVG(ir,api){
 const s=await exportJSON(ir,api);
 // Encode record directly as UTF-8 base27, bounded by legacy b27's input cap.
 const payload=b27(te.encode(s));
 return '<svg xmlns="http://www.w3.org/2000/svg" xmlns:vi="urn:visvg:space:1" viewBox="0 0 720 470"><metadata><vi:ir>'+payload+'</vi:ir></metadata>'+view(ir)+'</svg>';
}
export async function importSVG(s,api){
 check(typeof s==="string"&&s.length<=MAX*2+2000000,"SVG carrier size");
 const m=/<vi:ir>([0-9A-Q]*)<\/vi:ir>/.exec(s);check(m,"not ViSVG space carrier");
 const ir=JSON.parse(td.decode(unb27(m[1])));
 check(await exportSVG(ir,api)===s,"noncanonical or changed SVG carrier");return ir;
}
export async function exportTrit(ir,api){
 await verify(ir,api);
 const t=[];check(ir.source.length<=65536,"trit profile limit 64 KiB");
 for(const c of ir.source.payload)t.push(...idToTrits("0123456789ABCDEFGHIJKLMNOPQ".indexOf(c)));
 return {abi:ABI,alphabet:"visvg.byte27/1",count:t.length,packedHex:hex(pack5(t)),sha256:ir.source.sha256};
}
export async function verifyTrit(ir,p,api){
 const b=await verify(ir,api);check(p?.abi===ABI&&p.alphabet==="visvg.byte27/1"&&p.count===b.length*6&&b.length<=65536&&p.sha256===ir.source.sha256,"trit header");
 const t=unpack5(unhex(p.packedHex),p.count);let s="";
 for(let i=0;i<t.length;i+=3)s+="0123456789ABCDEFGHIJKLMNOPQ"[tritsToId(t.subarray(i,i+3))];
 check(equal(unb27(s),b),"trit source mismatch");return true;
}
export async function agentView(ir,api){
 await verify(ir,api);
 return {schema:"visvg.agent/1",sourceSha256:ir.source.sha256,converter:PIN,language:ir.domains.language,space:ir.domains.space,provenance:ir.domains.provenance,training:ir.training};
}
