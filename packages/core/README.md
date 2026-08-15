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

## Dosya dışlama

`discover(root, opts)`, `opts.exclude` içinde gitignore söz dizimli desenler kabul eder ve tarama
kökündeki `.saglitzsecureignore` dosyasını (varsa) aynı `parseGitignore`/`isIgnored` mekanizmasıyla
okur — `.gitignore` için kullanılanın aynısı, ikinci bir eşleştirici yazılmaz. Varsayılan boştur:
hiçbir şey dışlanmaz. Kurallar önce `.saglitzsecureignore`'dan, sonra `opts.exclude`'dan eklenir;
git'in "son eşleşen kural kazanır" kuralı gereği `opts.exclude` her zaman dosyadaki bir kuralı
geçersiz kılabilir (ör. dosyada `tests/**`, `opts.exclude`'da `!tests/keep.ts`). Her iki kaynaktan
gelen desenler `DiscoveryResult.excluded` içinde `{ count, patterns }` olarak döner; `patterns` iki
kaynaktan gelen, okunma sırasına göre tekilleştirilmiş ham desen dizileridir — eşleşmeyen bir desen
bile listede kalır, aksi hâlde bir yazım hatası sessizce görünmez olurdu. Bu, aracın kendi kararıyla
atladığı dosyalardan (`DiscoveryResult.skipped`) kasıtlı olarak ayrıdır: biri kullanıcının bilinçli
tercihi, diğeri aracın sınırı. `.saglitzsecureignore` bulunamaması (yok sayılır) ile okunamaması
(`discover` reddeder) ayrı ele alınır: kullanıcının istediği kapsam bilinmiyorsa sessizce farklı bir
kapsam taramak yerine yüksek sesle başarısız olunur.

## Lisans

MIT — bkz. [`LICENSE`](./LICENSE).
