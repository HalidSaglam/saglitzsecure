import { mkdir, readFile, writeFile } from 'node:fs/promises';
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
  return path;
}

export async function loadScan(root: string, scanId: string): Promise<ScanReport> {
  assertScanId(scanId);
  const raw = await readFile(join(root, DIR, 'scans', `${scanId}.json`), 'utf8');
  return JSON.parse(raw) as ScanReport;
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
