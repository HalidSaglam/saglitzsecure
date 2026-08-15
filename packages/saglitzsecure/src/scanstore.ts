import { mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Finding, ScanReport } from '@saglitz/security-core';

const DIR = '.saglitzsecure';

/**
 * `scanId` dosya yoluna girer. Bu tarayıcı taradığı depodan kod çalıştırmayı
 * reddediyor; çağıranın verdiği bir dizeyle rastgele dosya okuması da aynı
 * ölçüde kabul edilemez. Yalnızca deponun kendi ürettiği biçim kabul edilir.
 */
const SCAN_ID = /^scan_[0-9a-f]{16}$/;

function assertScanId(scanId: string): void {
  if (!SCAN_ID.test(scanId)) {
    throw new Error(`Geçersiz tarama kimliği: ${scanId}`);
  }
}

/**
 * `.saglitzsecure/scans/`'te kalıcı olarak tutulan en yeni tarama sayısı.
 * `verifyFixes` HER çağrıda tam bir anlık görüntü yazar ve bir düzeltme
 * döngüsü onu tekrar tekrar çağırabilir (ör. iki peş peşe no-op doğrulama iki
 * yeni dosya demektir) — bu dizin sınırsız büyümesin diye `saveScan` her
 * yazımdan sonra budamayı kendisi tetikler.
 */
const MAX_SCANS = 20;

/**
 * Tam sonuç her zaman diske yazılır. MCP yanıtı sayfalandığı için (spec §10.2)
 * kalan bulguların kaybolmadığı tek yer burasıdır.
 */
export async function saveScan(root: string, report: ScanReport): Promise<string> {
  const dir = join(root, DIR, 'scans');
  await mkdir(dir, { recursive: true });
  const path = join(dir, `${report.scanId}.json`);
  const serialised = `${JSON.stringify(report, null, 2)}\n`;
  await writeFile(path, serialised, 'utf8');
  await writeFile(join(root, DIR, 'last-scan.json'), serialised, 'utf8');
  await pruneScans(root);
  return path;
}

export async function loadScan(root: string, scanId: string): Promise<ScanReport> {
  assertScanId(scanId);
  const path = join(root, DIR, 'scans', `${scanId}.json`);
  let raw: string;
  try {
    raw = await readFile(path, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new Error(
        `Tarama bulunamadı: ${scanId}. Bu kimlik hiç var olmamış olabilir ya da saklama ` +
          `sınırının (en son ${MAX_SCANS} tarama, artı \`last-scan.json\`'ın işaret ettiği) ` +
          'dışında kalıp silinmiş olabilir. `scan_project`i yeniden çağırıp yeni bir taramadan ' +
          'devam edin.',
      );
    }
    throw error;
  }
  return JSON.parse(raw) as ScanReport;
}

/**
 * `last-scan.json`'ın o an işaret ettiği `scanId`yi döner — okunamıyorsa
 * (dosya yok, bozuk JSON, `scanId` alanı yok) `undefined`. Bu bir hata değil:
 * budama bu durumda yalnızca hiçbir şeyi ayrıca sabitlemeden en yeni
 * `MAX_SCANS` taramayı tutar.
 */
async function pinnedScanId(root: string): Promise<string | undefined> {
  try {
    const raw = await readFile(join(root, DIR, 'last-scan.json'), 'utf8');
    const parsed = JSON.parse(raw) as { scanId?: unknown };
    return typeof parsed.scanId === 'string' ? parsed.scanId : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Bir tarama dosyasının `startedAt`ını (epoch ms) döner — okunamıyorsa,
 * ayrıştırılamıyorsa ya da alan yoksa `undefined`. `mtime` DEĞİL bunun
 * kullanılma sebebi: `mtime` dosya sisteminin bir özelliğidir, verinin değil.
 * Bir arşivden çıkarma, bulut senkronu ya da yedekten geri yükleme — hiçbiri
 * egzotik değil, bir kullanıcının `.saglitzsecure/`i yedekleyebileceği sıradan
 * yollar — dosyaların `mtime`lerini yazılma sırasından bağımsız bir sıraya
 * sokabilir; eşit `mtime`ler ise sıralamayı `readdir`in (yazar sırası
 * OLMAYAN) sırasına düşürür. `startedAt` `scan.ts`te üretilir, `ScanReport`un
 * bir alanıdır ve `saveScan` onu olduğu gibi diske yazar — dosya sisteminden
 * değil, verinin kendisinden gelir.
 */
async function scanStartedAt(dir: string, file: string): Promise<number | undefined> {
  try {
    const raw = await readFile(join(dir, file), 'utf8');
    const parsed = JSON.parse(raw) as { startedAt?: unknown };
    if (typeof parsed.startedAt !== 'string') return undefined;
    const epochMs = Date.parse(parsed.startedAt);
    return Number.isNaN(epochMs) ? undefined : epochMs;
  } catch {
    return undefined;
  }
}

/**
 * `.saglitzsecure/scans/`'i en yeni `MAX_SCANS` dosyaya (`startedAt`a göre)
 * budar. `last-scan.json`'ın işaret ettiği tarama bu sayının DIŞINDA kalsa
 * bile ASLA silinmez — bir çağıranın (ör. bir düzeltme döngüsünün ortasındaki
 * Claude) hâlâ elinde tuttuğu bir `scanId`yi sessizce silmek, `loadScan`'ı
 * ona özel, açıklanamaz bir şekilde başarısız kılardı.
 *
 * `startedAt`ı okunamayan ya da ayrıştırılamayan bir dosya da ASLA silinmez:
 * hangi sırada olduğunu bilmediğimiz bir dosyayı budamak, o bilinmeyeni
 * "önemsiz" sayıp silmek demektir — bu faz boyunca bilinmeyeni "sorun yok"
 * sayan yerleri kapatmakla geçti, budama koduna yeni bir tane eklenmez.
 * Okunamayan bir dosyayı tutmanın bedeli disktir; silmenin bedeli veridir.
 *
 * Dizin zaten sınırın altındaysa (çoğunlukla böyledir) yalnızca bir `readdir`
 * maliyeti vardır, hiçbir dosya içeriği okunmaz.
 */
export async function pruneScans(root: string): Promise<void> {
  const dir = join(root, DIR, 'scans');
  let entries: string[];
  try {
    entries = await readdir(dir);
  } catch {
    return;
  }
  const files = entries.filter((entry) => entry.endsWith('.json'));
  if (files.length <= MAX_SCANS) return;

  const pinned = await pinnedScanId(root);
  const pinnedFile = pinned === undefined ? undefined : `${pinned}.json`;

  const withTimes = await Promise.all(files.map(async (file) => {
    const startedAt = await scanStartedAt(dir, file);
    return { file, startedAt };
  }));

  const rankable = withTimes.filter(
    (entry): entry is { file: string; startedAt: number } => entry.startedAt !== undefined,
  );
  const unrankable = withTimes.filter((entry) => entry.startedAt === undefined);
  rankable.sort((a, b) => b.startedAt - a.startedAt);

  const keep = new Set(rankable.slice(0, MAX_SCANS).map((entry) => entry.file));
  for (const entry of unrankable) keep.add(entry.file);
  if (pinnedFile !== undefined) keep.add(pinnedFile);

  await Promise.all(
    withTimes
      .filter((entry) => !keep.has(entry.file))
      .map((entry) => rm(join(dir, entry.file), { force: true })),
  );
}

export async function loadLastScan(root: string): Promise<ScanReport | undefined> {
  try {
    return JSON.parse(await readFile(join(root, DIR, 'last-scan.json'), 'utf8')) as ScanReport;
  } catch {
    return undefined;
  }
}

export interface Page {
  findings: Finding[];
  nextCursor?: string;
}

export function paginate(
  findings: readonly Finding[],
  cursor: string | undefined,
  limit: number,
): Page {
  // Bir çağıranın geçersiz `limit` değeri kırpılıp geçerliymiş gibi
  // yanıtlanmaz: 0 ilerlemeyen bir imleç üretir, negatif bir değer ise
  // `Array.slice`in ikinci ucu geriye saydığı için neredeyse tüm listeyi
  // döndürür — ikisi de "hata" yerine "makul bir sayfa" gibi görünür.
  if (!Number.isInteger(limit) || limit < 1) {
    throw new Error(`Sayfa boyutu en az 1 olmalıdır: ${limit}`);
  }

  const parsed = cursor === undefined ? 0 : Number.parseInt(cursor, 10);
  // Bozuk bir imleci hata yapmak yerine baştan başlatmak, MCP istemcisinin
  // bir yazım hatası yüzünden tüm sonuca erişimini kaybetmesini önler.
  const start = Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  const slice = findings.slice(start, start + limit);
  const end = start + slice.length;

  const page: Page = { findings: slice };
  if (end < findings.length) page.nextCursor = String(end);
  return page;
}
