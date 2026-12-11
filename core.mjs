// ViSVG / ViRA reference lossless transport. MIT.
export const ALPHABET="0123456789ABCDEFGHIJKLMNOPQ";
export const MAX=8*1024*1024;
export const PIN="8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708";
const enc=new TextEncoder();
const dec=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
const kinds=["cqn","cvss","svg"];
const check=(ok,msg)=>{if(!ok)throw Error(msg)};
export function b27(bytes){
  check(bytes instanceof Uint8Array&&bytes.length<=MAX,"byte limit/type");
  const parts=[];
  for(let p=0;p<bytes.length;p+=16384){
    let s="";
    for(const b of bytes.subarray(p,p+16384))s+=ALPHABET[Math.floor(b/27)]+ALPHABET[b%27];
    parts.push(s);
  }
  return parts.join("");
}
export function unb27(s){
  check(typeof s==="string"&&s.length%2===0&&s.length<=MAX*2,"digit length");
  const out=new Uint8Array(s.length/2);
  for(let i=0;i<out.length;i++){
    const a=ALPHABET.indexOf(s[2*i]),b=ALPHABET.indexOf(s[2*i+1]),v=a*27+b;
    check(a>=0&&b>=0&&v<=255,"invalid byte digits");out[i]=v;
  }
  return out;
}
export function trits(d){
  check(Number.isInteger(d)&&d>=0&&d<27,"invalid digit");
  return [Math.floor(d/9)-1,Math.floor(d/3)%3-1,d%3-1];
}
export function digit(t){
  check(Array.isArray(t)&&t.length===3&&t.every(v=>[-1,0,1].includes(v)),"invalid trits");
  return 9*(t[0]+1)+3*(t[1]+1)+t[2]+1;
}
export function glyph(d){return trits(d).map((v,i)=>[i,1-v]);}
export function unglyph(p){
  check(Array.isArray(p)&&p.length===3&&p.every((v,i)=>Array.isArray(v)&&v.length===2&&v[0]===i),"invalid glyph");
  return digit(p.map(v=>1-v[1]));
}
export async function sha(bytes){
  return Array.from(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
}
export async function bindConverter(bytes,api){
  check(await sha(bytes)===PIN&&api?.VERSION==="5.0.0-audit-safe"&&api.selfTest().ok,"converter fingerprint/self-test");
  return api;
}
function project(bytes,kind,api){
  if(kind==="svg")return null; // SVG byte source is opaque; optional scene analysis is separate.
  const s=dec.decode(bytes);
  const p=kind==="cqn"?api.fromCqn(s):api.fromCvss(s);
  return {cqn:p.cqn,cvss:p.cvss,cvn:p.cvn};
}
export async function encode(bytes,kind,api){
  check(kinds.includes(kind)&&api?.VERSION==="5.0.0-audit-safe","kind/converter");
  const payload=b27(bytes);
  return JSON.stringify({schema:"visvg.ir/1",kind,converter:PIN,codec:"visvg.byte27/1",length:bytes.length,sha256:await sha(bytes),payload,language:project(bytes,kind,api)});
}
export async function decode(record,api){
  check(typeof record==="string"&&record.length<=MAX*32+4096,"record limit");
  const r=JSON.parse(record);
  check(r&&r.schema==="visvg.ir/1"&&r.converter===PIN&&r.codec==="visvg.byte27/1"&&kinds.includes(r.kind),"unsupported record");
  const bytes=unb27(r.payload);
  check(bytes.length===r.length&&await sha(bytes)===r.sha256,"integrity failure");
  check(await encode(bytes,r.kind,api)===record,"noncanonical record or projection mismatch");
  return {bytes,kind:r.kind};
}
export async function toSVG(record,api){
  await decode(record,api);
  const payload=b27(enc.encode(record)); // bounded by MAX; transport has a smaller effective limit.
  return '<svg xmlns="http://www.w3.org/2000/svg" xmlns:vi="urn:visvg:1" viewBox="0 0 360 100"><metadata><vi:record codec="visvg.byte27/1">'+payload+'</vi:record></metadata><rect width="360" height="100" fill="#fff"/><text x="16" y="36" fill="#111" font-size="20">ViSVG / ViRA</text><text x="16" y="65" fill="#111" font-size="13">Lossless data carrier</text></svg>';
}
export async function fromSVG(svg,api){
  check(typeof svg==="string"&&svg.length<=MAX*2+1024,"carrier limit");
  const m=/<vi:record codec="visvg\.byte27\/1">([0-9A-Q]*)<\/vi:record>/.exec(svg);
  check(m,"not a ViSVG carrier");
  const record=dec.decode(unb27(m[1]));
  check(await toSVG(record,api)===svg,"noncanonical or modified carrier");
  return record;
}
