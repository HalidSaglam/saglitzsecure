import { execFile } from 'node:child_process';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { isDirectEntrypoint } from '../src/entrypoint.js';

const execFileAsync = promisify(execFile);
const REPO_ROOT = resolve(fileURLToPath(import.meta.url), '../../../..');
const CLI_SRC = join(REPO_ROOT, 'packages/saglitzsecure/src/cli.ts');
const MCP_SRC = join(REPO_ROOT, 'packages/saglitzsecure/src/mcp.ts');

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'saglitzsecure-entrypoint-'));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('isDirectEntrypoint', () => {
  // The regression this whole module exists for. npm installs a bin as a symlink
  // (`node_modules/.bin/saglitzsecure` → `../saglitzsecure/dist/cli.js`) and node does NOT
  // resolve that symlink in `process.argv[1]`, while `import.meta.url` is always the real
  // path. The previous guard compared the two raw strings, so through the symlink — the
  // ONLY way `npx saglitzsecure` ever reaches the CLI — it was false, and the CLI exited 0
  // having printed nothing.
  it('says yes when the module is reached through a symlink, as npm installs its bins', async () => {
    const real = join(dir, 'cli.js');
    const link = join(dir, 'bin-link');
    await writeFile(real, '// module body\n');
    await symlink(real, link);

    expect(isDirectEntrypoint(pathToFileURL(real).href, link)).toBe(true);
  });

  it('says yes when the module is run by its own path', async () => {
    const real = join(dir, 'cli.js');
    await writeFile(real, '// module body\n');

    expect(isDirectEntrypoint(pathToFileURL(real).href, real)).toBe(true);
  });

  // The reason the guard exists at all: importing the module (from a test, or from
  // another entrypoint) must NOT start the CLI or the server.
  it('says no when a different file is the program being run', async () => {
    const real = join(dir, 'cli.js');
    const other = join(dir, 'other.js');
    await writeFile(real, '// module body\n');
    await writeFile(other, '// another program\n');

    expect(isDirectEntrypoint(pathToFileURL(real).href, other)).toBe(false);
  });

  it('says no when there is no argv[1] at all', async () => {
    const real = join(dir, 'cli.js');
    await writeFile(real, '// module body\n');

    expect(isDirectEntrypoint(pathToFileURL(real).href, undefined)).toBe(false);
  });

  // A path that cannot be resolved proves nothing, and "do not run" is the safe answer:
  // a bin that fails to start is visible, an imported module that silently runs `main()`
  // is not.
  it('says no rather than throwing when a path cannot be resolved', () => {
    const missing = join(dir, 'does-not-exist.js');
    expect(isDirectEntrypoint(pathToFileURL(missing).href, missing)).toBe(false);
    expect(isDirectEntrypoint('data:text/javascript,0', missing)).toBe(false);
  });
});

// The unit tests above pin the decision; these two spawn the real entrypoints THROUGH a
// symlink, which is the shape of the bug as a user meets it. They run the sources with
// `tsx` so they need no prior `tsc --build` — a test that silently skips when `dist/` is
// missing would be exactly the kind of "looks green, verified nothing" this repository
// refuses.
describe('the bins start when reached through a symlink', () => {
  it('the CLI prints its usage', async () => {
    const link = join(dir, 'saglitzsecure');
    await symlink(CLI_SRC, link);

    const { stdout } = await execFileAsync('npx', ['tsx', link, '--help'], { cwd: REPO_ROOT });
    expect(stdout).toContain('saglitzsecure — security scan');
  }, 60_000);

  it('the MCP server answers initialize', async () => {
    const link = join(dir, 'saglitzsecure-mcp');
    await symlink(MCP_SRC, link);

    const initialize = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'entrypoint-test', version: '0.0.0' },
      },
    });

    const child = execFile('npx', ['tsx', link], { cwd: REPO_ROOT });
    const stdout = await new Promise<string>((resolveOut, rejectOut) => {
      let buffer = '';
      const timer = setTimeout(() => {
        child.kill();
        rejectOut(new Error(`the MCP server said nothing in time; stdout so far: ${buffer}`));
      }, 60_000);
      child.stdout?.on('data', (chunk: Buffer) => {
        buffer += chunk.toString();
        if (buffer.includes('\n')) {
          clearTimeout(timer);
          child.kill();
          resolveOut(buffer);
        }
      });
      child.on('error', (e) => { clearTimeout(timer); rejectOut(e); });
      child.stdin?.write(`${initialize}\n`);
    });

    const response = JSON.parse(stdout.split('\n')[0]!);
    expect(response.result.serverInfo.name).toBe('saglitzsecure');
  }, 90_000);
});
