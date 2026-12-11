import {sha,bindConverter} from "../core.mjs";
import {ingest,verify,exportSVG,exportJSON,exportGeoJSON,agentView,importSVG,importGeoJSON} from "./space.mjs";
const el=id=>document.getElementById(id);
let current,previewURL;
function save(s,name,type){const u=URL.createObjectURL(new Blob([s],{type})),a=document.createElement("a");a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),10000);}
try{
 const response=await fetch("../vendor/cvnss.cjs");if(!response.ok)throw Error("converter");
 const raw=await response.arrayBuffer();if(await sha(raw)!=="8137cdf0949444f5e7cec215befc9391d768701c9dafc5f93adcf3d0e58ba708")throw Error("converter hash");
 const u=URL.createObjectURL(new Blob([raw],{type:"text/javascript"}));try{await import(u);}finally{URL.revokeObjectURL(u);}
 const api=await bindConverter(raw,globalThis.CVNSSConverter);
 el("run").disabled=false;el("status").textContent="Sẵn sàng.";
 el("run").onclick=async()=>{current=null;el("exports").replaceChildren();el("read").disabled=true;el("preview").hidden=true;try{
  const f=el("file").files[0];if(!f||f.size>8*1024*1024)throw Error("Chọn tệp tối đa 8 MiB");
  const b=new Uint8Array(await f.arrayBuffer()),mode=el("mode").value;
  const ir=await ingest(b,{mode,media:f.type&&/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(f.type)?f.type:"application/octet-stream"},api);
  await verify(ir,api);current=ir;
  const rows=[["JSON",await exportJSON(ir,api),"json","application/json"],["GeoJSON",await exportGeoJSON(ir,api),"geojson","application/geo+json"],["Agent",JSON.stringify(await agentView(ir,api)),"agent.json","application/json"]];
  let note="";
  try{const s=await exportSVG(ir,api);await importSVG(s,api);rows.push(["SVG",s,"svg","image/svg+xml"]);if(previewURL)URL.revokeObjectURL(previewURL);previewURL=URL.createObjectURL(new Blob([s],{type:"image/svg+xml"}));el("preview").src=previewURL;el("preview").hidden=false;}catch(e){note="\nSVG không xuất được: "+e.message;}
  await importGeoJSON(rows[1][1],api);
  for(const [label,data,ext,type] of rows){const button=document.createElement("button");button.textContent="Xuất "+label;button.onclick=()=>save(data,f.name+"."+ext,type);el("exports").append(button);}
  const restore=document.createElement("button");restore.textContent="Tải byte gốc";restore.onclick=()=>save(b,f.name+".restored","application/octet-stream");el("exports").append(restore);
  el("status").textContent="PASS — "+b.length+" byte nguồn\n"+ir.domains.provenance.status+"\n"+ir.domains.language.map(x=>x.cqn).join("\n").slice(0,4000)+note;
  el("read").disabled=!ir.domains.language.length||!("speechSynthesis" in window);
 }catch(e){el("status").textContent="FAIL — "+e.message;}};
 el("read").onclick=()=>{if(!current)return;const a=new SpeechSynthesisUtterance(current.domains.language.map(x=>x.cqn).join(" ").slice(0,4000));a.lang="vi-VN";speechSynthesis.cancel();speechSynthesis.speak(a);};
}catch(e){el("status").textContent="FAIL — "+e.message;}
