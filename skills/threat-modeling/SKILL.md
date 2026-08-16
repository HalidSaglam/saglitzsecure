---
name: threat-modeling
description: Bir sistemin neye karşı korunması gerektiğini belirlemek için kullanılır — yeni bir projeye başlarken, bir mimari kararı vermeden önce, ya da "bu sistem yeterince güvenli mi" sorusu sorulduğunda. Kod okumaz; varlıkları, güven sınırlarını ve saldırgan modelini çıkarır.
---

# Tehdit modelleme

Bu skill bir denetim değil, bir çerçevedir: sistemin ne taşıdığını, kimin nereden
saldırabileceğini ve hangi hedefe göre tasarlanması gerektiğini belirler. Kod
**yazılmadan** ya da denetim **başlamadan önce** devreye girer.

Kullanıcı yazılmış kodun güvenli olup olmadığını soruyorsa bu skill değil, security-audit
skill'i devrededir; kod yazmadan önce belirli bir kararın (çerez, CORS, sır saklama gibi)
güvenli varsayılanını istiyorsa secure-by-default devrededir. Bu skill ikisinden de önce
gelir: hangi varlığın önemli olduğunu ve hangi sınırın korunması gerektiğini belirler,
sonra diğer ikisi o bilgiyle çalışır.

## 1. `threat_model` çağır

`path` olarak projenin mutlak kök dizinini ver. Dönen sonuç şunları taşır:

- **`assets`** — sistemin taşıdığı değerli şeyler (kullanıcı hesapları, sunucu tarafı sırlar,
  cihazda saklanan veri).
- **`trustBoundaries`** — hangi tarafın diğerine güvenmediği sınırlar (tarayıcı ↔ sunucu,
  uygulama ↔ ağ).
- **`attacker`** — modellenen saldırgan tipleri (kimliği doğrulanmamış kullanıcı, yetkisiz
  ama kimliği doğrulanmış kullanıcı, depoyu okuyabilen biri).
- **`targetLevel`** — önerilen ASVS seviyesi.
- **`path`** — her biri bir bilgi bölümüne (`knowledgeId`) ve o bölümün neden bu sırada
  geldiğine (`why`) bağlı, okunacak sıralı adımlar.

Proje tipi tespit edilemezse (`kinds` boş döner) araç yine de tür bağımsız bir çekirdek model
verir (sırlar, yetkilendirme, bağımlılıklar); `notes` alanı bunun projeye özgü varlık ve
sınırlarla elle tamamlanması gerektiğini söyler — bu notu atlama.

## 2. Seviye kararı kullanıcınındır

Araç `targetLevel` olarak L2 önerir, çünkü sistemin gerçek değerini bilemez: L1 yalnızca
düşük riskli, veri taşımayan uygulamalar için savunulabilir; L3 düzenlemeye tabi ya da yüksek
değerli sistemler içindir. L1 mi L3 mü daha uygun olduğunu kullanıcıya sor — sistemin ne
taşıdığını, kimin kullandığını, hangi düzenlemeye tabi olduğunu bilen odur. Aracın önerdiği
L2'yi sorgusuzca kabul edip kararı kullanıcı adına verme.

## 3. Yol adımlarını `security_guide` ile derinleştir

`path` içindeki her adım bir `knowledgeId`'ye bağlıdır ama o bölümün tam metnini taşımaz.
Kullanıcı bir adımı derinleştirmek istediğinde ya da adımı somut bir tavsiyeye çevirmen
gerektiğinde `security_guide`'ı o bölümün konusuyla çağır (`explain_finding` ilgili kuralın
bağlı olduğu bölümü de verir, bir bulgudan geliyorsan onu kullan). Bölümün tarihini ve
birincil kaynağını aktar; hafızadan tavsiye verme.

## 4. Motorun ulaşamadığı alanlar için `deep_review_protocol`'e geç

Tehdit modeli, statik olarak denetlenemeyen bir riski işaret ediyorsa (yetkilendirme mantığı,
tenant izolasyonu, iş mantığı istismarı, oturum yönetimi) bu skill orada durur ve
`deep_review_protocol`'e geçilir. Alan adı olarak yalnızca şu dördü kullanılır: `authz`,
`tenant`, `business-logic`, `session`. Protokol o alan için hangi dosyalara hangi sırayla
bakılacağını ve kanıtsız bulgu yazma yasağını verir; bulguları bu skill değil, o protokol
üretir.

## Yasaklar

- **Tehdit modeli bir bulgu listesi değildir.** Bu skill hiçbir açığın var olduğunu iddia
  etmez; neye bakılması gerektiğini söyler. "Muhtemelen burada bir açık var" bir bulgu değil,
  `deep_review_protocol` ya da `scan_project` ile doğrulanacak bir varsayımdır.
- **Bulgu iddiası kanıtsız yapılmaz.** Bir bulgu iddiası yalnızca `scan_project`'in ürettiği
  ya da `deep_review_protocol`'ün dosya+satır kanıtıyla desteklediği bir sonuçtan gelir; bu
  skill'in kendisi hiçbirini üretmez.
- **Seviye kararı varsayılmaz.** `targetLevel` bir öneridir, nihai karar değildir; kullanıcıya
  sorulmadan L1 ya da L3'e atlanmaz.
- **Kapsanmayan bir alan için yöntem uydurma.** `deep_review_protocol` dört alan dışında bir
  şey kabul etmez; kullanıcının kastettiği alanı bu dörde eşle, karşılığı yoksa aracın verdiği
  reddi olduğu gibi aktar.
