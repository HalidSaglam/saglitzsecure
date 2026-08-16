/**
 * Reads only the subset of XML plist that the phase 0 rules need: dict, array,
 * string, integer, real, true/false. The rule engine under `src/core/` may
 * depend on `zod` alone (Global Constraints, enforced by
 * `tests/core-boundary.test.ts`), so no XML library can be added.
 *
 * Input that cannot be parsed does not quietly return an empty result; the
 * failure is reported explicitly and the caller records it in the "skipped"
 * list (spec §9).
 */
export type PlistValue = string | number | boolean | PlistValue[] | { [key: string]: PlistValue };

export interface PlistOk {
  ok: true;
  value: Record<string, PlistValue>;
  /** Dot-joined key path → the 1-based line of the `<key>` tag. */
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
      throw new Error(`The \`<${name}>\` tag was not closed (at line ${token?.line ?? '?'})`);
    }
  }

  /** A `<string>` body may be empty; then no text token arrives at all. */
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
    if (token === undefined) throw new Error('Unexpected end of file');

    if (token.kind === 'empty') {
      if (token.name === 'true') return true;
      if (token.name === 'false') return false;
      if (token.name === 'string') return '';
      if (token.name === 'array') return [];
      if (token.name === 'dict') return {};
      return '';
    }

    if (token.kind !== 'open') throw new Error(`Unexpected token at line ${token.line}`);

    switch (token.name) {
      case 'string':
      case 'data':
      case 'date':
        return this.readText(token.name);
      case 'integer':
      case 'real': {
        const raw = this.readText(token.name);
        // `Number()` reads a body like `0x1A` as 26. Plist tools write decimal;
        // a non-decimal body is not silently converted to a number.
        const numeric = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(raw.trim());
        if (!numeric) return raw;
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
          if (ahead === undefined) throw new Error('The `<array>` tag was not closed');
          if (ahead.kind === 'close' && ahead.name === 'array') { this.index += 1; return items; }
          // Array elements join the path by their index; otherwise a key with
          // the same name in two sibling `dict`s would collide on a single
          // `keyLines` entry and the finding would point at the wrong line.
          const elementPath = path === '' ? String(items.length) : `${path}.${items.length}`;
          items.push(this.parseValue(elementPath));
        }
      }
      case 'dict':
        return this.parseDict(path);
      default:
        throw new Error(`Unknown plist tag \`<${token.name}>\` at line ${token.line}`);
    }
  }

  parseDict(path: string): Record<string, PlistValue> {
    const result: Record<string, PlistValue> = {};
    for (;;) {
      const token = this.next();
      if (token === undefined) throw new Error('The `<dict>` tag was not closed');
      if (token.kind === 'close' && token.name === 'dict') return result;
      if (token.kind !== 'open' || token.name !== 'key') {
        throw new Error(`Expected a \`<key>\` inside the \`<dict>\` at line ${token.line}`);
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
    return { ok: false, reason: 'Binary plist is not supported in this release.' };
  }
  if (!/<plist\b/.test(source)) {
    return { ok: false, reason: 'No `<plist>` root element found; the file is not an XML plist.' };
  }

  const tokens = tokenize(source);
  const start = tokens.findIndex((t) => t.kind === 'open' && t.name === 'dict');
  if (start < 0) return { ok: false, reason: 'No root `<dict>` found inside `<plist>`.' };

  const keyLines = new Map<string, number>();
  const parser = new Parser(tokens.slice(start + 1), keyLines);
  try {
    return { ok: true, value: parser.parseDict(''), keyLines };
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) };
  }
}

function walkExact(
  node: PlistValue | undefined,
  segments: readonly string[],
): PlistValue | undefined {
  let current = node;
  for (const segment of segments) {
    if (typeof current !== 'object' || current === null || Array.isArray(current)) return undefined;
    current = (current as Record<string, PlistValue>)[segment];
    if (current === undefined) return undefined;
  }
  return current;
}

function walkGreedy(
  node: Record<string, PlistValue>,
  path: string,
): PlistValue | undefined {
  let current: PlistValue = node;
  let rest = path;
  while (rest !== '') {
    if (typeof current !== 'object' || current === null || Array.isArray(current)) return undefined;
    const dict = current as Record<string, PlistValue>;
    const key = Object.keys(dict)
      .filter((candidate) => rest === candidate || rest.startsWith(`${candidate}.`))
      .sort((a, b) => b.length - a.length)[0];
    if (key === undefined) return undefined;
    const next = dict[key];
    if (next === undefined) return undefined;
    current = next;
    rest = rest.length === key.length ? '' : rest.slice(key.length + 1);
  }
  return current;
}

/**
 * The array form is exact and can address any key.
 *
 * The string form is ergonomic, but the dot does two jobs: it is the separator
 * and it can also be a character inside a key. ATS's `NSExceptionDomains`
 * dictionary is keyed by domain names (`api.example.com`), so a naive
 * `split('.')` would break that key into three levels and report "absent" —
 * silently missing the very exception the rule needs to see. So at each level
 * the LONGEST key matching the head of the remaining path is chosen. If both
 * `a` and `a.b` exist, the longer one wins; use the array form when exactness
 * is required.
 */
export function plistGet(
  value: Record<string, PlistValue>,
  path: string | readonly string[],
): PlistValue | undefined {
  return typeof path === 'string' ? walkGreedy(value, path) : walkExact(value, path);
}
