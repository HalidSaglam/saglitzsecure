//
// Choosing WHICH safe-code block a remediation step hands back.
//
// Spec §5.1 promises the safe code in the project's own idiom: a project that writes
// `res.cookie` should get `res.cookie`, one that writes `cookies().set` should get that
// form. The knowledge documents do carry both forms — but as prose lead-ins ("Express /
// Node — setting the cookie directly:", "Next.js — the server-side cookie API:") over
// fenced code, which is structure for a reader and nothing at all for a program.
//
// The tempting shortcut is to pick the block whose prose looks closest to the project.
// This repository has already shipped one heuristic built on incidental text similarity
// — a subsequence "closeness" rule that confidently pointed users at the wrong knowledge
// area for ordinary English sentences, and had to be replaced by a curated table. Making
// the same bet on the CODE A USER PASTES INTO THEIR CODEBASE would be the same mistake in
// a worse place: a near-miss there is not a wrong link, it is wrong code.
//
// So the document DECLARES instead, and this module SELECTS:
//
//     <!-- idiom: cookieApi=res.cookie -->
//     Express / Node — setting the cookie directly:
//
//     ```ts
//     res.cookie('session', sessionId, { … });
//     ```
//
// The marker is an HTML comment because it has to satisfy four things at once: it is
// invisible in rendered markdown (the documents are read by humans on GitHub), it is
// trivially strippable by a line filter (so an unmatched document falls back to text
// byte-identical to what it returned before markers existed), it is unambiguous to parse
// (no markdown construct can be mistaken for it), and it needs no frontmatter schema
// change — the marker sits WHERE THE BLOCK IS, which is the only place it can be kept
// honest by eye. A frontmatter table listing "block 2 is for Next.js" would drift the
// first time a block was inserted; this cannot.
//
// `fact` is a field of `ProjectIdiom` and `value` is one the detector can actually
// produce — never a free-text label. `validateIdiomMarkers` holds every marker in the
// corpus to both, and to two further rules (no document may mark two blocks for the same
// fact and value; a marker must actually have a block under it).
//
// The selection rule is deliberately narrow: EXACTLY ONE marked block must name a value
// this project has. Zero matches, or two, and the whole section comes back as it always
// did, with the existing honesty machinery saying the code is generic. Nothing is ever
// picked for being "closest".
//

import { DETECTED_FRAMEWORKS, PACKAGE_MANAGERS } from './core/index.js';
import {
  COOKIE_APIS,
  ENV_EXAMPLE_FILES,
  HEADER_CONFIG_FILES,
  type ProjectIdiom,
} from './idiom.js';

/**
 * One line, an HTML comment, nothing else on it. Anchored at both ends so a sentence
 * merely CONTAINING the words cannot be read as a marker.
 */
export const IDIOM_MARKER = /^<!--\s*idiom:\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(\S(?:.*\S)?)\s*-->$/;

/**
 * What a marker may name, and what makes it match.
 *
 * The mapped type over `keyof ProjectIdiom` is the guarantee, not decoration: a fact
 * that is not a field of `ProjectIdiom` cannot be added here, and a field left out is a
 * compile error. "Every marker names a real `ProjectIdiom` field" is therefore checked
 * by `tsc` for this table and by `validateIdiomMarkers` for the documents.
 *
 * `values` is the domain the DETECTOR can produce, so a marker written for a value that
 * could never be detected is caught in the corpus rather than sitting there matching
 * nothing forever.
 */
export interface IdiomFactSpec {
  /**
   * How fine-grained the fact is, and therefore whether a marker may key on it at all.
   *
   * This rule was learned the expensive way. `web/cors-and-cross-origin` was marked
   * `framework=next` in the first round: an EXACT declaration, no guessing anywhere — and
   * still wrong, because `framework` is read once for the whole repository from
   * `next.config.*` while a finding belongs to ONE FILE. A Next.js repository carrying an
   * Express or custom server is ordinary, and there a CORS finding in `src/server.ts` was
   * answered with a Next.js Route Handler. The declaration was right and the GRAIN was
   * wrong, which is a failure no amount of care in writing markers can catch.
   *
   * So:
   *
   * - `'file'` — derived from the source the findings are in, so it tracks how the code
   *   being fixed is actually written. A marker may key on it.
   * - `'project'` — read once for the whole repository (a config file, a lockfile). It says
   *   nothing about the file a finding is in, so a marker may NOT key on it. Selecting a
   *   variant on a project-wide fact hands some file the wrong variant, and the tool cannot
   *   tell which file.
   *
   * A project-grained fact is not useless — `idiomFor`/`isTailored` legitimately read all
   * five to decide `tailored`, because "a fact was read" is a claim about the project. It
   * is choosing CODE on one that is refused.
   *
   * Wanting the CORS variants back means finding a file-level fact that separates them, or
   * making the selector rule-aware. Both are design work, not a marker.
   */
  grain: 'file' | 'project';
  /** Every value `detectIdiom` can produce for this fact. */
  values: readonly string[];
  /** Does this project actually carry `value` for this fact? */
  matches: (idiom: ProjectIdiom, value: string) => boolean;
}

const basename = (path: string): string => path.split('/').pop() ?? '';

export const IDIOM_FACTS: { [K in keyof ProjectIdiom]-?: IdiomFactSpec } = {
  // Read once for the whole repository, from `next.config.*` and friends. Says nothing
  // about the file any given finding is in — see `grain`, and the CORS round it cost.
  // A project can carry several frameworks at once, so this is membership, not equality.
  framework: {
    grain: 'project',
    values: DETECTED_FRAMEWORKS,
    matches: (idiom, value) => idiom.framework.includes(value),
  },
  // One lockfile for the repository.
  packageManager: {
    grain: 'project',
    values: PACKAGE_MANAGERS,
    matches: (idiom, value) => idiom.packageManager === value,
  },
  // Counted across the SOURCE, from the same corpus the findings come from: a project whose
  // dominant spelling is `res.cookie` is a project whose cookie call sites are written that
  // way. This is what makes it the one fact a marker may key on today.
  cookieApi: {
    grain: 'file',
    values: COOKIE_APIS,
    matches: (idiom, value) => idiom.cookieApi === value,
  },
  // The single place the repository configures headers.
  headerConfigFile: {
    grain: 'project',
    values: HEADER_CONFIG_FILES,
    matches: (idiom, value) => idiom.headerConfigFile === value,
  },
  // One template file for the repository. (`envExampleFile` holds a PATH; only its basename
  // is an enumerable value.)
  envExampleFile: {
    grain: 'project',
    values: ENV_EXAMPLE_FILES,
    matches: (idiom, value) =>
      idiom.envExampleFile !== undefined && basename(idiom.envExampleFile) === value,
  },
};

const isKnownFact = (fact: string): fact is keyof ProjectIdiom =>
  Object.prototype.hasOwnProperty.call(IDIOM_FACTS, fact);

/**
 * Why a marker may not key on this fact, or `undefined` when it may. One sentence, because
 * it is shown to whoever wrote the marker and the field name alone would not tell them
 * anything they did not already know.
 */
function grainRefusal(fact: keyof ProjectIdiom, spec: IdiomFactSpec): string | undefined {
  if (spec.grain === 'file') return undefined;
  return (
    `keys on \`${fact}\`, which is read once for the whole repository while a finding ` +
    'belongs to one file. Selecting code on a project-wide fact hands the wrong variant to ' +
    'any file that does not match the repository as a whole — an Express server inside a ' +
    'Next.js repository, say. A marker may only key on a fact derived from the source the ' +
    `findings are in (\`grain: 'file'\`); separating these variants needs such a fact or a ` +
    'rule-aware selector, not a marker'
  );
}

interface RawMarker {
  fact: string;
  value: string;
  /** 0-based index of the marker line within the text it was found in. */
  line: number;
  raw: string;
  /**
   * 0-based index of the line closing the fenced block this marker introduces, or -1
   * when no fence follows it. -1 is a defect, not a variant: a marker with nothing
   * under it declares a block that does not exist.
   */
  blockEnd: number;
}

/**
 * Which lines are a fence delimiter or sit inside a fence. The same rule `sectionOf`
 * applies to headings, applied to markers: a marker-shaped line inside a code fence is
 * an EXAMPLE of the syntax, not a declaration. Without this, a document explaining how
 * markers work would create live ones by writing them down.
 */
function fencedLines(lines: readonly string[]): boolean[] {
  const out: boolean[] = [];
  let inFence = false;
  for (const line of lines) {
    if (line.trimStart().startsWith('```')) {
      out.push(true);
      inFence = !inFence;
      continue;
    }
    out.push(inFence);
  }
  return out;
}

function markersIn(text: string): RawMarker[] {
  const lines = text.split('\n');
  const fenced = fencedLines(lines);
  const isDelimiter = (i: number): boolean => lines[i]!.trimStart().startsWith('```');
  const out: RawMarker[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    if (fenced[i] === true) continue;
    const match = IDIOM_MARKER.exec(lines[i]!.trim());
    if (match === null) continue;

    // The block runs from the line after the marker through the END of the first fenced
    // code block below it — so the prose lead-in above the fence travels with the code
    // and the snippet still reads as an instruction rather than a bare fence.
    let opened = -1;
    let blockEnd = -1;
    for (let j = i + 1; j < lines.length; j += 1) {
      // The next marker ends the search: this one's block would have opened first.
      if (opened < 0 && fenced[j] !== true && IDIOM_MARKER.test(lines[j]!.trim())) break;
      if (!isDelimiter(j)) continue;
      if (opened < 0) opened = j;
      else { blockEnd = j; break; }
    }

    out.push({ fact: match[1]!, value: match[2]!, line: i, raw: lines[i]!.trim(), blockEnd });
  }

  return out;
}

export interface MarkedBlock {
  fact: string;
  value: string;
  /** The lead-in prose plus the fenced code, exactly as the document writes them. */
  text: string;
}

/** Every well-formed marked block of a `## Correct configuration` section, in document order. */
export function markedBlocksOf(section: string): MarkedBlock[] {
  const lines = section.split('\n');
  return markersIn(section)
    .filter((marker) => marker.blockEnd >= 0)
    .map((marker) => ({
      fact: marker.fact,
      value: marker.value,
      text: lines.slice(marker.line + 1, marker.blockEnd + 1).join('\n').trim(),
    }));
}

function removeMarkerLines(text: string): string {
  const lines = text.split('\n');
  const fenced = fencedLines(lines);
  return lines
    // A marker-shaped line inside a fence is part of the safe code and stays.
    .filter((line, i) => fenced[i] === true || !IDIOM_MARKER.test(line.trim()))
    .join('\n');
}

/**
 * The section without its marker lines. This is what makes "an unmarked document behaves
 * exactly as it does now" also true of a MARKED document that matched nothing: the
 * fallback text is byte-identical to the section as it read before any marker was added.
 */
export function stripIdiomMarkers(section: string): string {
  return removeMarkerLines(section).trim();
}

/**
 * A document body as it is PRESENTED — to a terminal by `saglitzsecure explain`, or as JSON
 * to a model by `explain_finding` and `security_guide`.
 *
 * The markers are invisible in RENDERED markdown, which is how the documents are read on
 * GitHub. It is not how this product ships them: both of its channels are raw text, and a
 * human reading `<!-- idiom: cookieApi=res.cookie -->` in their terminal is being shown the
 * tool's internals. The marker is a declaration for the selector and for nobody else, so it
 * is removed at every boundary where the body leaves for a reader.
 *
 * Deliberately does NOT trim, unlike `stripIdiomMarkers`: a body with no markers must come
 * back byte-identical, leading blank line included.
 */
export function presentableBody(body: string): string {
  return removeMarkerLines(body);
}

export interface SnippetSelection {
  snippet: string;
  /**
   * Set only when a marked block was selected FOR THIS PROJECT, naming the fact and
   * value that drove the choice. Absent means `snippet` is the whole section.
   */
  selectedFor?: { fact: string; value: string };
}

/**
 * The safe code for this project.
 *
 * Exactly one match selects; anything else falls back to the whole section. Two matches
 * are as much a refusal as zero — with two blocks legitimately serving this project there
 * is no basis for preferring one, and preferring one anyway is the guess this module
 * exists to avoid.
 */
export function selectSnippet(section: string, idiom: ProjectIdiom): SnippetSelection {
  const matched = markedBlocksOf(section).filter((block) => {
    if (!isKnownFact(block.fact)) return false;
    const spec = IDIOM_FACTS[block.fact];
    // Grain and value domain are enforced HERE as well as in the corpus test, and for the
    // same reason: `validateIdiomMarkers` only runs against the documents this repository
    // ships. A document edited downstream, or one added between test runs, must not be able
    // to choose the code a user pastes into their codebase on a fact this mechanism refuses.
    if (grainRefusal(block.fact, spec) !== undefined) return false;
    return spec.values.includes(block.value) && spec.matches(idiom, block.value);
  });

  if (matched.length !== 1) return { snippet: stripIdiomMarkers(section) };
  const only = matched[0]!;
  return {
    snippet: only.text,
    selectedFor: { fact: only.fact, value: only.value },
  };
}

export interface MarkerViolation {
  /** 1-based, within the document body. */
  line: number;
  marker: string;
  reason: string;
}

/**
 * Every way a marker in a knowledge document can be wrong. Returns them all rather than
 * throwing on the first: a corpus check should report the whole corpus.
 *
 * `body` is the full document body and `section` its `## Correct configuration` section,
 * extracted by the caller with the REAL `sectionOf` — a marker anywhere else is inert,
 * and inert is worse than absent, because it looks like a declaration that works.
 */
export function validateIdiomMarkers(body: string, section: string): MarkerViolation[] {
  const violations: MarkerViolation[] = [];
  const at = (marker: RawMarker, reason: string): void => {
    violations.push({ line: marker.line + 1, marker: marker.raw, reason });
  };

  const inSection = new Map<string, number>();
  for (const marker of markersIn(section)) {
    inSection.set(marker.raw, (inSection.get(marker.raw) ?? 0) + 1);
  }

  const seen = new Set<string>();
  for (const marker of markersIn(body)) {
    const remaining = inSection.get(marker.raw) ?? 0;
    if (remaining === 0) {
      at(marker, 'is outside the `## Correct configuration` section, where nothing reads it');
    } else {
      inSection.set(marker.raw, remaining - 1);
    }

    if (!isKnownFact(marker.fact)) {
      at(marker, `names \`${marker.fact}\`, which is not a field of \`ProjectIdiom\``);
      continue;
    }

    const spec = IDIOM_FACTS[marker.fact];
    const refusal = grainRefusal(marker.fact, spec);
    if (refusal !== undefined) at(marker, refusal);

    if (!spec.values.includes(marker.value)) {
      at(
        marker,
        `names the value \`${marker.value}\`, which the detector never produces for ` +
        `\`${marker.fact}\` (it produces: ${spec.values.join(', ')})`,
      );
    }

    const key = `${marker.fact}=${marker.value}`;
    if (seen.has(key)) {
      at(marker, `marks a second block for \`${key}\`; the selection would be ambiguous`);
    }
    seen.add(key);

    if (marker.blockEnd < 0) {
      at(marker, 'has no fenced code block under it, so it declares a block that does not exist');
    }
  }

  return violations;
}
