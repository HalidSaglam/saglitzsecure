import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Finding, ScanReport } from '@saglitz/security-core';

const DIR = '.saglitzsecure';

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
