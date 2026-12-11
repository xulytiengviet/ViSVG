import {bindConverter,encode,decode,toSVG,fromSVG,sha} from "./core.mjs";
const el=id=>document.getElementById(id), status=el("status");
function save(data,name,type){
 const url=URL.createObjectURL(new Blob([data],{type})),a=document.createElement("a");
 a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
}
try{
 const response=await fetch("./vendor/cvnss.cjs");if(!response.ok)throw Error("Không đọc được converter");
 const raw=await response.arrayBuffer();
 // Execute only the fixed, locally shipped, SHA-256-pinned converter.
 if(await sha(raw)!=="8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708")throw Error("Sai fingerprint");
 const blob=URL.createObjectURL(new Blob([raw],{type:"text/javascript"}));
 try{await import(blob);}finally{URL.revokeObjectURL(blob);}
 const api=await bindConverter(raw,globalThis.CVNSSConverter);
 for(const [id,fn] of Object.entries({
 pack:async(f)=>{const bytes=new Uint8Array(await f.arrayBuffer()),r=await encode(bytes,el("kind").value,api);const back=await decode(r,api);if(await sha(back.bytes)!==await sha(bytes))throw Error("Round-trip");save(r,f.name+".visvg.json","application/json");return bytes.length;},
 wrap:async(f)=>{const bytes=new Uint8Array(await f.arrayBuffer()),r=await encode(bytes,el("kind").value,api),s=await toSVG(r,api);if(await fromSVG(s,api)!==r)throw Error("Round-trip");save(s,f.name+".carrier.svg","image/svg+xml");return bytes.length;},
 restore:async(f)=>{const s=await f.text(),r=s.startsWith("<svg")?await fromSVG(s,api):s;const back=await decode(r,api);save(back.bytes,"restored."+ (back.kind==="svg"?"svg":"txt"),"application/octet-stream");return back.bytes.length;}
 })){
  el(id).disabled=false;el(id).onclick=async()=>{try{const f=el("file").files[0];if(!f)throw Error("Chọn tệp");if(f.size>64*1024*1024)throw Error("Tệp quá lớn");const n=await fn(f);status.textContent="PASS — "+n+" byte được kiểm chứng."; }catch(e){status.textContent="FAIL — "+e.message;}};
 }
 status.textContent="Converter audit-safe: PASS. Chọn tệp để bắt đầu.";
}catch(e){status.textContent="FAIL — "+e.message;}
