# Changelog

## 0.1.0 — 2026-08-14

Faz 0: statik, parser gerektirmeyen güvenlik taraması.

- 15 kural: gömülü sırlar, şifrelenmemiş HTTP adresleri, güvenlik header'ları (CSP, HSTS, X-Content-Type-Options, frame koruması), çerez bayrakları, CORS, kilit dosyası varlığı ve Apple platform yapılandırması (App Transport Security, izin gerekçeleri).
- İki yüz: `saglitzsecure` CLI (`scan`, `explain`, `knowledge --freshness`) ve `saglitzsecure-mcp` MCP sunucusu (`scan_project`, `explain_finding`, `security_guide`, `knowledge_freshness`).
- 8 bölümlük, tarihli ve birincil kaynaklı bilgi tabanı; her kural bir bölüme bağlıdır.
- JSON, Markdown ve şema doğrulanmış SARIF 2.1.0 çıktı biçimleri.
