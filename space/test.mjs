import assert from "node:assert/strict";
import fs from "node:fs/promises";
import {createRequire} from "node:module";
import {bindConverter} from "../core.mjs";
import {ingest,verify,exportJSON,exportSVG,exportGeoJSON,importSVG,importGeoJSON,exportTrit,verifyTrit,agentView} from "./space.mjs";
const req=createRequire(import.meta.url),api=await bindConverter(await fs.readFile(new URL("../vendor/cvnss.cjs",import.meta.url)),req("../vendor/cvnss.cjs"));
const te=new TextEncoder(),geo={type:"FeatureCollection",features:[{type:"Feature",geometry:{type:"Point",coordinates:[106.375,10.243]},properties:{name:"Bến Tre"}},{type:"Feature",geometry:{type:"LineString",coordinates:[[106,10],[107,11]]},properties:{name:"Đường"}}]};
const cases=[
 ["opaque","application/pdf",Uint8Array.of(37,80,68,70,0,255)],
 ["opaque","audio/wav",Uint8Array.of(82,73,70,70,0,128)],
 ["opaque","application/octet-stream",Uint8Array.from({length:256},(_,i)=>i)],
 ["cqn","text/plain",te.encode("Tôi yêu tiếng Việt.\r\nòa oà e\u0302\u0301")],
 ["cvn","text/plain",te.encode("toiy iwy")],
 ["cvss","text/plain",te.encode("ed es od of os")],
 ["json","application/json",te.encode('{"name":"Tiếng Việt","x":1.00,"nested":["Đất"]}')],
 ["geojson","application/geo+json",te.encode(JSON.stringify(geo))],
 ["svg","image/svg+xml",te.encode('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><text>Tiếng Việt</text></svg>')],
 ["opaque","application/octet-stream",new Uint8Array()]
];
for(const [mode,media,b] of cases){
 const ir=await ingest(b,{mode,media},api),json=await exportJSON(ir,api),svg=await exportSVG(ir,api),gj=await exportGeoJSON(ir,api);
 assert.deepEqual(await verify(JSON.parse(json),api),b);
 assert.deepEqual(await verify(await importSVG(svg,api),api),b);
 assert.deepEqual(await verify(await importGeoJSON(gj,api),api),b);
 assert.equal(await exportSVG(await importSVG(svg,api),api),svg);
 assert.equal(await exportGeoJSON(await importGeoJSON(gj,api),api),gj);
 assert.equal(await verifyTrit(ir,await exportTrit(ir,api),api),true);
 const agent=await agentView(ir,api);assert.equal(agent.training.eligible,false);
 assert.equal(Object.hasOwn(agent,"source"),false);
 assert.ok(!svg.includes("<script>"));
 assert.equal(JSON.parse(gj).features.length,mode==="geojson"?2:0);
 const bad=structuredClone(ir);bad.source.sha256="0".repeat(64);await assert.rejects(verify(bad,api));
 await assert.rejects(importSVG(svg.replace("ViSVG /","changed /"),api));
 const badG=JSON.parse(gj);badG.features.push({type:"Feature",geometry:null,properties:{}});await assert.rejects(importGeoJSON(JSON.stringify(badG),api));
}
await assert.rejects(ingest(te.encode(JSON.stringify({type:"FeatureCollection",features:[{type:"Feature",geometry:{type:"Point",coordinates:[200,10]},properties:{}}]})),{mode:"geojson"},api));
await assert.rejects(ingest(Uint8Array.of(255),{mode:"cqn"},api));
console.log("PASS: 10 source fixtures x JSON/SVG/GeoJSON exact recovery, canonical carriers, trit ABI, agent policy and negative cases");
