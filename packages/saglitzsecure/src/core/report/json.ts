import type { ScanReport } from './types.js';

export function toJson(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
