#!/usr/bin/env node
//
// Yayınlamadan önce hatalı bir şeyi reddeder.
//
// SaglitzDesign'ın tek paketlik sürümünden farkı: burada iki paket var ve
// aralarında npm/MCP Registry'nin kendiliğinden fark edemeyeceği bir sıralama
// bağımlılığı var. `saglitzsecure`, `@saglitz/security-core`'u TAM sürüm
// eşleşmesiyle (aralık değil) bağımlılık olarak taşır — `packages/saglitzsecure/
// package.json`'daki `dependencies["@saglitz/security-core"]` alanı. `core`
// yayınlanmadan `saglitzsecure` yayınlanırsa, `npm install saglitzsecure` o
// tam sürümü registry'de bulamaz ve kurulum başarısız olur; ya da daha kötüsü,
// sürüm numaraları kayarsa (core 0.2.0'a çıktı ama saglitzsecure hâlâ 0.1.0'ı
// istiyor) kurulum YANLIŞ ama VAR OLAN bir sürümü sessizce çeker.
//
// Bu yüzden bu betik hem "her şey tutarlı mı" (sürüm kilit adımı, `files`
// dizileri, bilgi tabanı bölüm sayısı) hem de "yayınlanabilir mi" (temiz
// çalışma ağacı, tam test paketi, `tsc --build`) sorularını TEK yerde
// sorar — npm ve MCP Registry'nin ikisi de bir sürümü yeniden yayınlamayı
// reddeder, yani geç fark edilen bir hata geri alınamaz, yalnızca bir sonraki
// patch ile üzeri örtülebilir.
//
// Kullanım:
//   node scripts/preflight-release.mjs             # depo kökünden
//   node scripts/preflight-release.mjs --skip-build # sürüm/dosya kontrolleri, `tsc`/test'siz —
//     yalnızca betiğin KENDİSİ üzerinde elle, yayın DIŞI hızlı yinelemede kullanılır. Bir
//     yayın sırasında (`npm_lifecycle_event=prepublishOnly`) bu bayrak REDDEDİLİR — atlanmaz,
//     hata olur — çünkü aksi hâlde build/test hiç çalışmadan yayın yeşil görünebilirdi.
//
// Her iki paketin de `prepublishOnly`'sinde çalışır (bkz. RELEASING.md); ikisi de betiği
// argümansız çağırır, yani `--skip-build`'in bir yayına ulaşmasının TEK yolu, birinin onu
// elle `npm publish -- --skip-build` gibi bir şeyle geçirmeye çalışmasıdır — yukarıdaki
// `npm_lifecycle_event` kontrolü tam olarak bunu durdurur.

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const readJson = (relPath) => JSON.parse(readFileSync(join(root, relPath), "utf8"));

// `npm audit --omit=dev`'in JSON gövdesini yorumlayan mantık; başarı ve `catch` dallarında
// AYNI şekilde uygulanmalı, aksi hâlde ikisi zamanla farklı varsayılanlara sürüklenebilir
// (nitekim önceki hâlde ikisi de "okunamayan sayı = 0 açık" varsayımında birleşmişti). Modül
// olarak import edildiğinde (aşağıdaki `main()` çalıştırılmadan) testten doğrudan çağrılabilsin
// diye `export` edilir.
export function auditVerdict(report) {
  const total = report?.metadata?.vulnerabilities?.total;
  if (typeof total !== "number") {
    return {
      ok: false,
      message:
        "`npm audit --omit=dev` çıktısı okunamadı: `metadata.vulnerabilities.total` sayı değil. " +
        "Açık olmadığını doğrulayamadığımız için yayın durduruldu.",
    };
  }
  if (total > 0) {
    return {
      ok: false,
      message: `npm audit --omit=dev, ${total} açık bildiriyor — yayınlanan paketler bunlarla gider. \`npm audit --omit=dev\` çalıştırıp düzeltin.`,
    };
  }
  return { ok: true, message: "npm audit --omit=dev — 0 açık" };
}

// Asıl denetim yalnızca betik doğrudan çalıştırıldığında yürür — `import`la (yukarıdaki
// `auditVerdict` gibi saf fonksiyonları test etmek için) yüklendiğinde `git`/`npm`/ağ
// yan etkisi TETİKLENMEZ.
const isMain = process.argv[1] === fileURLToPath(import.meta.url);
if (isMain) await main();

async function main() {
  const errors = [];
  const ok = [];
  const warnings = [];
  const fail = (msg) => errors.push(msg);
  const pass = (msg) => ok.push(msg);
  const warn = (msg) => warnings.push(msg);

  const skipBuild = process.argv.includes("--skip-build");

  // ── 1. Çalışma ağacı temiz mi ─────────────────────────────────────────────
  // Yayınlanan tarbal, commit edilmemiş bir değişiklik taşırsa, `git tag`'in
  // işaret ettiği ağaç ile npm'e giden ağaç birbirinden FARKLI olur — kimse bu
  // farkı fark etmez, çünkü ikisi de "başarılı" görünür.
  {
    const status = execFileSync("git", ["status", "--porcelain"], { cwd: root, encoding: "utf8" });
    if (status.trim()) {
      fail(`çalışma ağacı temiz değil:\n${status.trim().split("\n").map((l) => `      ${l}`).join("\n")}`);
    } else {
      pass("çalışma ağacı temiz");
    }
  }

  // ── 2. `tsc --build` ve tam test paketi ───────────────────────────────────
  // `npm test`, workspace kökünden İKİ paketin testlerini birden çalıştırır
  // (vitest.config.ts kökte tek konfigürasyon). Tek paket yayınlanıyor olsa
  // bile ikisi birden doğrulanır — `core`'daki bir kırılma `saglitzsecure`'un
  // testlerinde yakalanabilir ve tam tersi.
  if (skipBuild) {
    if (process.env.npm_lifecycle_event === "prepublishOnly") {
      // Bu, betiğin argümansız çağrıldığı `prepublishOnly`'ye normal şartlarda
      // ulaşamaz (bkz. dosya başındaki not) — ama biri elle `npm publish --
      // --skip-build` gibi bir şey deneseydi, build/test HİÇ ÇALIŞMADAN bir
      // yayın yeşile çıkabilirdi. Yayın bağlamında bu bayrak bir hatadır.
      fail(
        "--skip-build, bir yayın bağlamında (`npm_lifecycle_event=prepublishOnly`) reddedildi: " +
        "`tsc --build` ve test paketi bir yayından ÖNCE atlanamaz. Bu bayrak yalnızca betiği " +
        "elle, yayın DIŞI hızlı yinelemede kullanmak içindir.",
      );
    } else {
      // `pass` DEĞİL: bu bir doğrulama değil, doğrulamanın atlandığının kaydı.
      // Ayrı bir işaretle (`!`) basılır ki çıktıdaki kesintisiz ✓ sütununa
      // karışıp "her şey doğrulandı" izlenimi vermesin.
      warn("`tsc --build` ve test paketi ATLANDI (--skip-build) — bu bir ✓ DEĞİL, sadece atlandığının kaydı.");
    }
  } else {
    try {
      execFileSync("npm", ["run", "build"], { cwd: root, stdio: "pipe" });
      pass("`tsc --build` — 0");
    } catch (e) {
      fail(`\`tsc --build\` başarısız:\n${(e.stdout ?? "").toString()}${(e.stderr ?? "").toString()}`);
    }
    try {
      execFileSync("npx", ["vitest", "run"], { cwd: root, stdio: "pipe" });
      pass("test paketi (`npx vitest run`) — yeşil");
    } catch (e) {
      fail(`test paketi başarısız:\n${(e.stdout ?? "").toString()}${(e.stderr ?? "").toString()}`);
    }
  }

  // ── 3. Sürüm kilidi ────────────────────────────────────────────────────────
  const corePkg = readJson("packages/core/package.json");
  const securePkg = readJson("packages/saglitzsecure/package.json");
  const coreVersion = corePkg.version;
  const secureVersion = securePkg.version;
  const pinnedCoreVersion = securePkg.dependencies?.["@saglitz/security-core"];

  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(coreVersion ?? "")) {
    fail(`packages/core/package.json sürümü "${coreVersion}" geçerli bir semver değil`);
  }
  if (coreVersion !== secureVersion) {
    fail(
      `iki paketin sürümü uyuşmuyor: @saglitz/security-core@${coreVersion}, saglitzsecure@${secureVersion}. ` +
      "İkisi de birlikte, aynı sürümle yayınlanır.",
    );
  } else {
    pass(`paket sürümleri eşleşiyor — ${coreVersion}`);
  }

  if (pinnedCoreVersion !== coreVersion) {
    fail(
      `saglitzsecure'un @saglitz/security-core bağımlılığı "${pinnedCoreVersion}" diyor, ` +
      `ama core'un kendi sürümü ${coreVersion}. Bu alan bir ARALIK değil TAM sürüm olmalı ` +
      "(\"^\" veya \"~\" YOK) — aksi hâlde `core`'un yayınlanmamış bir sürümü sessizce çekilebilir.",
    );
  } else if (/^[\^~]/.test(pinnedCoreVersion ?? "")) {
    fail(
      `saglitzsecure'un @saglitz/security-core bağımlılığı bir ARALIK taşıyor ("${pinnedCoreVersion}"). ` +
      "Bu depoda core, saglitzsecure ile aynı anda ve aynı sürümle yayınlanan dahili bir paket; " +
      "aralık kullanmak, henüz yayınlanmamış bir sürümün sessizce çekilmesine izin verir.",
    );
  } else {
    pass(`saglitzsecure → @saglitz/security-core bağımlılığı tam sürüme sabit — ${pinnedCoreVersion}`);
  }

  // ── 3b. Sürüm sabitleri: scan.ts'in VERSION'ı ve mcp.ts'in McpServer'a ────
  // verdiği sürüm, package.json ile eşleşmeli. `scan.ts`, VERSION'ı artık
  // package.json'dan OKUYARAK türetir (ikinci bir sabit yazılmaz) ve `mcp.ts`
  // aynı VERSION'ı import edip kullanır — yani ikisi zaten TEK kaynaktan
  // besleniyor. Yine de bu kontrol burada durur: biri gelecekte bunu tekrar
  // bir dize sabitine çevirirse (`version: '0.1.0'` gibi), derleme ve testler
  // bunu YAKALAMAZ — yalnızca gerçekten çalıştırıp sunucunun istemcilere ne
  // söylediğini ve raporun neyi damgaladığını okumak yakalar. `--skip-build`
  // ile atlanır: o modda `dist/` güncel olmayabilir.
  if (!skipBuild) {
    try {
      const scanModule = await import(join(root, "packages/saglitzsecure/dist/scan.js"));
      if (scanModule.VERSION !== secureVersion) {
        fail(
          `packages/saglitzsecure/dist/scan.js → VERSION "${scanModule.VERSION}" package.json ` +
          `sürümüyle ("${secureVersion}") eşleşmiyor — her tarama raporuna YANLIŞ bir sürüm damgalanır.`,
        );
      } else {
        pass(`scan.ts VERSION — ${secureVersion} ile eşleşiyor`);
      }

      const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
      const { InMemoryTransport } = await import("@modelcontextprotocol/sdk/inMemory.js");
      const mcpModule = await import(join(root, "packages/saglitzsecure/dist/mcp.js"));
      const server = mcpModule.createServer();
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      const client = new Client({ name: "preflight-release", version: "0.0.0" });
      await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
      try {
        const serverInfo = client.getServerVersion();
        if (serverInfo?.version !== secureVersion) {
          fail(
            `MCP sunucusu istemcilere sürüm "${serverInfo?.version}" bildiriyor, ` +
            `package.json ise "${secureVersion}" diyor — bir istemci sunucunun kendisi ` +
            "hakkında yanlış bilgi alır.",
          );
        } else {
          pass(`MCP sunucusunun bildirdiği sürüm — ${secureVersion} ile eşleşiyor`);
        }

        // ── 3c. Araç sayısı: sekiz ──────────────────────────────────────────
        // Bilgi tabanı ve skill sayıları neden pinlendiyse (adım 6-7) aynı
        // gerekçe: yeni bir araç kasıtlı bir eylem olmalı, sessizce büyümemeli.
        const { tools } = await client.listTools();
        if (tools.length !== 8) {
          fail(`MCP sunucusu 8 araç bekleniyor, ${tools.length} kayıtlı: ${tools.map((t) => t.name).join(", ")}`);
        } else {
          pass(`MCP sunucusu — 8 araç`);
        }
      } finally {
        await client.close();
        await server.close();
      }
    } catch (e) {
      fail(`sürüm sabiti / araç sayısı kontrolü çalıştırılamadı:\n${e?.stack ?? String(e)}`);
    }
  } else {
    warn("sürüm sabiti / araç sayısı kontrolü ATLANDI (--skip-build) — bu bir ✓ DEĞİL.");
  }

  // ── 4. core'un tek çalışma zamanı bağımlılığı zod olmalı ──────────────────
  // core'un XML/YAML/ağ isteği gibi ek bir bağımlılık taşımaması bir tasarım
  // kararı (bkz. packages/core/README.md): kurallar ayrıştırıcı gerektirmez ve
  // bunu koruyan tek şey bu kontrol.
  {
    const deps = Object.keys(corePkg.dependencies ?? {});
    if (deps.length !== 1 || deps[0] !== "zod") {
      fail(
        `@saglitz/security-core'un çalışma zamanı bağımlılıkları tam olarak { zod } olmalı, ` +
        `şu an: ${JSON.stringify(corePkg.dependencies ?? {})}`,
      );
    } else {
      pass("@saglitz/security-core'un tek çalışma zamanı bağımlılığı — zod");
    }
  }

  // ── 5. `files` dizilerindeki her yol var mı ────────────────────────────────
  // `dist` yalnızca build sonrası vardır (adım 2 bunu garanti eder). `knowledge`
  // ve `skills`, saglitzsecure'un KENDİ dizininde `prepack` çalışana kadar
  // mevcut değildir (bkz. .gitignore) — o yüzden onlar için kökteki gerçek
  // kaynak denetlenir, `prepack`'in kopyalayacağı şeyin ta kendisi.
  function checkFiles(pkgDir, files, { knownRootCopies = [] } = {}) {
    // `files` yoksa ya da boşsa bu "kontrol edilecek bir şey yok" DEĞİL — npm
    // varsayılan olarak `.npmignore`/`.gitignore`'a uymayan HER ŞEYİ paketler,
    // yani bu alanın eksikliği tam olarak bu kontrolün önlemeye çalıştığı şeyi
    // (paketin tüm dizininin sessizce yayınlanmasını) doğrudan üretir.
    if (!Array.isArray(files) || files.length === 0) {
      fail(
        `${pkgDir}/package.json → "files" dizisi yok ya da boş. Bu durumda npm, ".npmignore" ` +
        "olmadıkça dizindeki HER ŞEYİ (node_modules, kaynak, test fikstürleri dahil) tarbala " +
        "koyar — bu kontrolün var olma sebebi tam olarak bunu önlemek.",
      );
      return;
    }
    for (const entry of files) {
      if (entry.startsWith("!")) continue; // negatif desen, varlık kontrolü gerektirmez
      if (knownRootCopies.includes(entry)) {
        const rootPath = join(root, entry);
        if (!existsSync(rootPath)) fail(`${pkgDir}/package.json → files: "${entry}" kökte yok (${rootPath})`);
        else pass(`${pkgDir} → "${entry}" kökten kopyalanacak, kaynak mevcut`);
        continue;
      }
      const p = join(root, pkgDir, entry);
      if (!existsSync(p)) fail(`${pkgDir}/package.json → files: "${entry}" mevcut değil (${p})`);
      else pass(`${pkgDir} → "${entry}" mevcut`);
    }
  }
  checkFiles("packages/core", corePkg.files);
  checkFiles("packages/saglitzsecure", securePkg.files, { knownRootCopies: ["knowledge", "skills"] });

  // ── 6. Bilgi tabanı: on bir bölüm ──────────────────────────────────────────
  // Faz 0'da 8, Faz 1a üç yeni bölüm ekledi (threat model + deep review
  // protokolünün dayandığı bölümler). Bu sayı kasıtlı olarak sabittir — yeni
  // bir bölüm eklemek bu kontrolü kırar, yani eklemenin bilinçli bir eylem
  // olmasını sağlar.
  function countMarkdownFiles(dir) {
    let count = 0;
    for (const entry of readdirSync(dir)) {
      const p = join(dir, entry);
      if (statSync(p).isDirectory()) count += countMarkdownFiles(p);
      else if (entry.endsWith(".md")) count += 1;
    }
    return count;
  }
  {
    const knowledgeDir = join(root, "knowledge");
    const n = existsSync(knowledgeDir) ? countMarkdownFiles(knowledgeDir) : 0;
    if (n !== 11) fail(`knowledge/ altında 11 bölüm bekleniyor, ${n} bulundu`);
    else pass("knowledge/ — 11 bölüm");
  }

  // ── 7. skills/: dört skill ──────────────────────────────────────────────────
  // Faz 0'da 2 (security-audit, secure-by-default), Faz 1a iki yeni skill
  // ekledi (threat-modeling, remediation). Aynı gerekçe: sabit sayı, kasıtlı kırılma.
  {
    const skillsDir = join(root, "skills");
    const n = existsSync(skillsDir)
      ? readdirSync(skillsDir).filter((e) => statSync(join(skillsDir, e)).isDirectory()).length
      : 0;
    if (n !== 4) fail(`skills/ altında 4 skill dizini bekleniyor, ${n} bulundu`);
    else pass("skills/ — 4 skill");
  }

  // ── 8. server.json sürümü ──────────────────────────────────────────────────
  {
    const manifest = readJson("server.json");
    const manifestVersions = [manifest.version, ...(manifest.packages ?? []).map((p) => p.version)];
    const stale = manifestVersions.filter((v) => v !== secureVersion);
    if (stale.length) {
      fail(
        `server.json ${[...new Set(stale)].join(", ")} diyor, paketler ${secureVersion}. ` +
        "server.json'ı elle güncelleyip commit edin.",
      );
    } else {
      pass(`server.json — ${manifestVersions.length} sürüm alanı ${secureVersion} ile eşleşiyor`);
    }

    const expectedMcpName = manifest.name;
    if (securePkg.mcpName !== expectedMcpName) {
      fail(
        `packages/saglitzsecure/package.json'daki mcpName ("${securePkg.mcpName}") ` +
        `server.json'ın name'iyle ("${expectedMcpName}") uyuşmuyor.`,
      );
    } else {
      pass(`mcpName — server.json ile eşleşiyor (${expectedMcpName})`);
    }

    const npmPkg = (manifest.packages ?? []).find((p) => p.registryType === "npm");
    if (npmPkg?.identifier !== securePkg.name) {
      fail(
        `server.json'daki npm paket kimliği ("${npmPkg?.identifier}") ` +
        `saglitzsecure'un package.json adıyla ("${securePkg.name}") uyuşmuyor.`,
      );
    } else {
      pass(`server.json npm paket kimliği — ${npmPkg.identifier}`);
    }
  }

  // ── 9. `npm audit --omit=dev` sıfır olmalı ─────────────────────────────────
  // Yalnızca kullanıcının GERÇEKTEN kurduğu şey sayılır. Tam ağaçtaki
  // (dev dahil) açıklar bilgilendirme amaçlıdır ve burada yayını DURDURMAZ —
  // bkz. RELEASING.md'deki "npm audit kararı": ilk yayında bunların tamamı
  // dev-only `vitest` zincirindeydi (düzeltmesi majör bir sürüm atlaması) ve
  // kullanıcıya giden tarbalın içinde `vitest` hiç yok.
  {
    // `report` sözlüğe İKİ yoldan da (başarı ya da `catch`) ulaşabilir; hangi
    // yoldan geldiğine bakılmaksızın `auditVerdict` ile AYNI mantıkla
    // yorumlanır — bkz. fonksiyonun tanımındaki not.
    let report;
    try {
      const out = execFileSync("npm", ["audit", "--omit=dev", "--json"], { cwd: root, encoding: "utf8" });
      report = JSON.parse(out);
    } catch (e) {
      // npm audit, açık bulunduğunda sıfırdan farklı bir çıkış koduyla döner;
      // stdout'taki JSON yine de okunabilir olduğu için oradan sayıyı al.
      try {
        report = JSON.parse((e.stdout ?? "").toString());
      } catch {
        fail(`npm audit --omit=dev çalıştırılamadı:\n${(e.stdout ?? "").toString()}${(e.stderr ?? "").toString()}`);
      }
    }
    if (report !== undefined) {
      const verdict = auditVerdict(report);
      if (verdict.ok) pass(verdict.message);
      else fail(verdict.message);
    }
  }

  // ── Sonuç ───────────────────────────────────────────────────────────────
  console.log("preflight-release");
  for (const line of ok) console.log(`  ✓ ${line}`);
  for (const line of warnings) console.log(`  ! ${line}`);
  for (const line of errors) console.log(`  ✗ ${line}`);

  if (errors.length) {
    console.error(`\npreflight-release — ${errors.length} sorun. Hiçbir şey yayınlanmadı.`);
    process.exit(1);
  }
  console.log(`\npreflight-release — tamam. @saglitz/security-core@${coreVersion} ve saglitzsecure@${secureVersion} tutarlı.`);
}
