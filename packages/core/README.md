# @saglitz/security-core

`@saglitz/security-core`, SaglitzSecure'un altında çalışan bulgu modelini (`Finding`, `Evidence`,
`ScanReport`), 15 fazlı kural motorunu ve JSON/Markdown/SARIF rapor üreticilerini taşıyan çekirdek
kütüphanedir; kurallar ayrıştırıcı (parser) gerektirmez ve doğrudan metin, header yapılandırması ve
`Info.plist` üzerinde çalışır. Tek çalışma zamanı bağımlılığı `zod`'dur — bu paket XML, YAML veya
ağ isteği gibi ek bağımlılıklar taşımaz ve tek başına kullanılmak üzere tasarlanmamıştır; onun yerine
`saglitzsecure` (CLI + MCP sunucusu) ve `saglitzdesign-mcp` tarafından gömülür.

Bu sürüm **şunları kapsamaz**: keşif katmanı (`discovery.ts`) yalnızca kendi tanıdığı uzantı ve
dosya adlarını okur — Python, Go, Ruby, PHP, Java gibi diğer dillerdeki kaynaklar bu sürümde hiç
taranmaz. Kurallar dil bağımsızdır ama keşif katmanı bunları hiçbir zaman kurallara ulaştırmaz; bir
projede bulgu çıkmaması, o projenin bu dillerden birinde yazıldığı durumda "temiz" anlamına gelmez.

## Lisans

MIT — bkz. [`LICENSE`](./LICENSE).
