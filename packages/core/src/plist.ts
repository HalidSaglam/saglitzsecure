/**
 * XML plist'in yalnızca Faz 0 kurallarının ihtiyaç duyduğu alt kümesini okur:
 * dict, array, string, integer, real, true/false. `@saglitz/security-core`
 * yalnızca `zod`'a bağlı olduğu için (Global Constraints) bir XML kütüphanesi
 * eklenemez.
 *
 * Ayrıştırılamayan girdi sessizce boş sonuç dönmez; başarısızlık açıkça
 * bildirilir ve çağıran onu "atlandı" listesine yazar (spec §9).
 */
export type PlistValue = string | number | boolean | PlistValue[] | { [key: string]: PlistValue };

export interface PlistOk {
  ok: true;
  value: Record<string, PlistValue>;
  /** Nokta ile birleştirilmiş anahtar yolu → `<key>` etiketinin 1-tabanlı satırı. */
  keyLines: Map<string, number>;
}

export interface PlistFailure {
  ok: false;
  reason: string;
}

export type PlistResult = PlistOk | PlistFailure;

type Token =
  | { kind: 'open'; name: string; line: number }
  | { kind: 'close'; name: string; line: number }
  | { kind: 'empty'; name: string; line: number }
  | { kind: 'text'; value: string; line: number };

const TAG =
  /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!DOCTYPE[^>]*>|<\/([A-Za-z0-9_]+)\s*>|<([A-Za-z0-9_]+)[^>]*\/>|<([A-Za-z0-9_]+)[^>]*>/g;

function decodeEntities(text: string): string {
  return text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, code: string) => String.fromCodePoint(Number(code)))
    .replace(/&amp;/g, '&');
}

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  const lineStarts = [0];
  for (let i = 0; i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) lineStarts.push(i + 1);
  }
  const lineAt = (offset: number): number => {
    let low = 0;
    let high = lineStarts.length - 1;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      if (lineStarts[mid]! <= offset) low = mid;
      else high = mid - 1;
    }
    return low + 1;
  };

  TAG.lastIndex = 0;
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = TAG.exec(source)) !== null) {
    if (match.index > cursor) {
      const raw = source.slice(cursor, match.index);
      if (raw.trim() !== '') {
        tokens.push({ kind: 'text', value: decodeEntities(raw.trim()), line: lineAt(cursor) });
      }
    }
    const line = lineAt(match.index);
    if (match[1] !== undefined) tokens.push({ kind: 'close', name: match[1], line });
    else if (match[2] !== undefined) tokens.push({ kind: 'empty', name: match[2], line });
    else if (match[3] !== undefined) tokens.push({ kind: 'open', name: match[3], line });
    cursor = match.index + match[0].length;
  }
  return tokens;
}

class Parser {
  private index = 0;

  constructor(
    private readonly tokens: readonly Token[],
    readonly keyLines: Map<string, number>,
  ) {}

  peek(): Token | undefined {
    return this.tokens[this.index];
  }

  next(): Token | undefined {
    const token = this.tokens[this.index];
    this.index += 1;
    return token;
  }

  expectClose(name: string): void {
    const token = this.next();
    if (token === undefined || token.kind !== 'close' || token.name !== name) {
      throw new Error(`\`${name}\` etiketi kapatılmamış (satır ${token?.line ?? '?'})`);
    }
  }

  /** Bir `<string>` gövdesi boş olabilir; metin belirteci hiç gelmez. */
  readText(name: string): string {
    const token = this.peek();
    if (token !== undefined && token.kind === 'text') {
      this.index += 1;
      this.expectClose(name);
      return token.value;
    }
    this.expectClose(name);
    return '';
  }

  parseValue(path: string): PlistValue {
    const token = this.next();
    if (token === undefined) throw new Error('Beklenmedik dosya sonu');

    if (token.kind === 'empty') {
      if (token.name === 'true') return true;
      if (token.name === 'false') return false;
      if (token.name === 'string') return '';
      if (token.name === 'array') return [];
      if (token.name === 'dict') return {};
      return '';
    }

    if (token.kind !== 'open') throw new Error(`Beklenmedik belirteç, satır ${token.line}`);

    switch (token.name) {
      case 'string':
      case 'data':
      case 'date':
        return this.readText(token.name);
      case 'integer':
      case 'real': {
        const raw = this.readText(token.name);
        const parsed = Number(raw);
        return Number.isNaN(parsed) ? raw : parsed;
      }
      case 'true':
        this.expectClose('true');
        return true;
      case 'false':
        this.expectClose('false');
        return false;
      case 'array': {
        const items: PlistValue[] = [];
        for (;;) {
          const ahead = this.peek();
          if (ahead === undefined) throw new Error('`array` etiketi kapatılmamış');
          if (ahead.kind === 'close' && ahead.name === 'array') { this.index += 1; return items; }
          items.push(this.parseValue(path));
        }
      }
      case 'dict':
        return this.parseDict(path);
      default:
        throw new Error(`Bilinmeyen plist etiketi \`${token.name}\`, satır ${token.line}`);
    }
  }

  parseDict(path: string): Record<string, PlistValue> {
    const result: Record<string, PlistValue> = {};
    for (;;) {
      const token = this.next();
      if (token === undefined) throw new Error('`dict` etiketi kapatılmamış');
      if (token.kind === 'close' && token.name === 'dict') return result;
      if (token.kind !== 'open' || token.name !== 'key') {
        throw new Error(`\`dict\` içinde \`key\` bekleniyordu, satır ${token.line}`);
      }
      const keyLine = token.line;
      const key = this.readText('key');
      const fullPath = path === '' ? key : `${path}.${key}`;
      this.keyLines.set(fullPath, keyLine);
      result[key] = this.parseValue(fullPath);
    }
  }
}

export function parsePlist(source: string): PlistResult {
  if (source.startsWith('bplist')) {
    return { ok: false, reason: 'İkili (binary) plist bu sürümde desteklenmiyor.' };
  }
  if (!/<plist\b/.test(source)) {
    return { ok: false, reason: '`<plist>` kök öğesi bulunamadı; dosya XML plist değil.' };
  }

  const tokens = tokenize(source);
  const start = tokens.findIndex((t) => t.kind === 'open' && t.name === 'dict');
  if (start < 0) return { ok: false, reason: '`<plist>` içinde kök `<dict>` bulunamadı.' };

  const keyLines = new Map<string, number>();
  const parser = new Parser(tokens.slice(start + 1), keyLines);
  try {
    return { ok: true, value: parser.parseDict(''), keyLines };
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) };
  }
}

export function plistGet(
  value: Record<string, PlistValue>,
  path: string,
): PlistValue | undefined {
  let current: PlistValue | undefined = value;
  for (const segment of path.split('.')) {
    if (typeof current !== 'object' || current === null || Array.isArray(current)) return undefined;
    current = (current as Record<string, PlistValue>)[segment];
    if (current === undefined) return undefined;
  }
  return current;
}
