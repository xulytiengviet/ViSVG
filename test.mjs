import assert from "node:assert/strict";
import fs from "node:fs/promises";
import {createRequire} from "node:module";
import {b27,unb27,trits,digit,glyph,unglyph,encode,decode,toSVG,fromSVG,bindConverter} from "./core.mjs";
const require=createRequire(import.meta.url);
const api=await bindConverter(await fs.readFile(new URL("./vendor/cvnss.cjs",import.meta.url)),require("./vendor/cvnss.cjs"));
for(let i=0;i<27;i++){assert.equal(digit(trits(i)),i);assert.equal(unglyph(glyph(i)),i);}
for(let i=0;i<256;i++)assert.deepEqual(unb27(b27(Uint8Array.of(i))),Uint8Array.of(i));
let state=20261211;
const rng=()=>{state=(Math.imul(state,1664525)+1013904223)>>>0;return state>>>24;};
for(let i=0;i<1000000;i++){const a=Uint8Array.of(rng(),rng(),rng(),rng());assert.deepEqual(unb27(b27(a)),a);}
const te=new TextEncoder();
const cases=[["cqn","Tôi yêu tiếng Việt.\r\nòa oà ủy uỷ iêu yêu\n"],["cqn","\uFEFFe\u0302\u0301 É 😀\0"],["cvss","toiy iwy vidf ed es od of os"],["svg",'<?xml version="1.0"?>\r\n<svg xmlns="http://www.w3.org/2000/svg"><!-- é --><path d="M01.00 0 L 4 5"/><text>Tiếng Việt</text></svg>'],["svg",""],["svg","<svg><script>alert(1)</script></svg>"]];
for(const [kind,s] of cases){
 const bytes=te.encode(s),r=await encode(bytes,kind,api),svg=await toSVG(r,api);
 assert.deepEqual((await decode(r,api)).bytes,bytes);
 assert.equal(await fromSVG(svg,api),r);
 assert.equal(await toSVG(await fromSVG(svg,api),api),svg);
 assert.equal(await encode(bytes,kind,api),r);
 await assert.rejects(fromSVG(svg.replace("Lossless data carrier","Changed"),api));
 const altered=JSON.parse(r);altered.sha256="0".repeat(64);await assert.rejects(decode(JSON.stringify(altered),api));
}
for(const s of ["0","QQ","-1","aa"])assert.throws(()=>unb27(s));
if(process.argv[2]){
 const bytes=await fs.readFile(process.argv[2]),r=await encode(bytes,"svg",api);
 assert.deepEqual((await decode(await fromSVG(await toSVG(r,api),api),api)).bytes,new Uint8Array(bytes));
 console.log("External SVG exact round-trip:",bytes.length,"bytes");
}
console.log("PASS: 27 trit/glyph, 256 byte, 1,000,000 seeded codec cases, 6 end-to-end cases and negative checks.");
