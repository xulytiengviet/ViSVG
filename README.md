# ViSVG — Universal Symbolic Information Infrastructure
Long Ngo · CVNSS4.0 · Base27 · Trit · research preview v0.2.0

[Space IR Studio](space/index.html) · [ViRA v1 Studio](index.html) · [IR contract](specs/space-1.md) · [Ecosystem audit](specs/ecosystem-lock.json)

Machine-to-machine: original bytes + CVNSS projection + typed domains. Human view: Quốc ngữ, static SVG projection, GeoJSON for verified GIS coordinates, optional device TTS. Universal *byte ingestion*, not universal semantic parsing. No AI in inverse, no training certification.

Node 22+:
```sh
node test.mjs
node space/test.mjs
node space/cli.mjs ingest cqn text/plain input.txt ir.json
node space/cli.mjs export svg ir.json view.svg
node space/cli.mjs export geojson ir.json view.geojson
node space/cli.mjs export agent ir.json agent.json
node space/cli.mjs import svg view.svg restored.json
node space/cli.mjs restore restored.json original.txt
```
Use modes opaque, cqn, cvn, cvss, json, geojson, svg. Serve via localhost/HTTPS. Browser GUI not independently verified. 8 MiB source, smaller SVG carrier cap; text projection <=16000 UTF-16 units per span; JSON 10000 nodes and depth 64; trit export <=64 KiB. JSON/GeoJSON carriers contain raw data; not anonymized, not encrypted. GeoJSON supports FeatureCollection Point/MultiPoint/LineString/null only, coordinates explicit WGS84. Non-GIS data yields empty features + foreign member, not geospatial conversion. External editors may strip carrier data. Original SVG not rendered or executed. No PDF/OCR/ASR semantic parser in v0.2. No native B27N/B27F/B27T or Demand pack integration. No automatic training upload.

## ViRA v1 retained
### Run (Node 22+)
```sh
node test.mjs
node test.mjs sample.svg
node cli.mjs encode svg sample.svg sample.visvg.json
node cli.mjs to-svg sample.visvg.json carrier.svg
node cli.mjs from-svg carrier.svg recovered.visvg.json
node cli.mjs decode recovered.visvg.json restored.svg
```
Use kind cqn or cvss for strict UTF-8 text. Output files are never overwritten. Browser: serve root via python -m http.server 8080; open localhost:8080. HTTPS or localhost needed for WebCrypto. No server uploads. Browser not yet independently tested.

## Contract
See [spec](specs/ViRA-1.md). Exact raw transport + deterministic CVNSS text projection. SVG source preserved as opaque bytes, not rendered or semantically parsed in this release. Canonical carrier is a static SVG with embedded record, not an original-scene rendering. Metadata removal invalidates carrier. All comparisons are byte-level, not visual. SHA-256 is integrity, not authentication. 8 MiB raw cap; SVG carrier effective cap smaller (encoded record <= 8 MiB). Explicit rejection, no truncation. CVNSS ambiguity preserved by original bytes, not guessed.

Converter unchanged from [CVNSS4.0](https://github.com/xulytiengviet/CVNSS4.0), Git blob 1d9d336bf19d8aa59807761cf02f99f35718748e; SHA-256 pinned. CVNSS4.0 by Kiều Trường Lâm and Trần Tư Bình, certificate 1850/2020/QTG (25/3/2020). Vendor Apache-2.0; see vendor/LICENSE. 

## Roadmap / nonclaims
Inspired by [Qwen-SVG](https://github.com/QwenLM/Qwen-SVG); no upstream code or assets copied. Future: structured geometry ISA, animation, CodeAudio, semantic alignment, B27F and vios.trit/1 adapters, Demand .vim/.vimw packaging of unchanged IR, ViCore SDK. Byte27 transport is independent of existing B27 wire formats. No production certification, cross-platform pass or 100% benchmark claim until tests actually run. 1M seeded tests cover codec only, not all SVG semantics.
