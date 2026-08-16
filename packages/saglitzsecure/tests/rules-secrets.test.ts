import { describe, expect, it } from 'vitest';
import { runRules } from '../src/core/registry.js';
import { secretRules } from '../src/core/rules/secrets.js';
import type { ProjectProfile, ScannedFile } from '../src/core/types.js';

const project: ProjectProfile = { root: '/r', kinds: ['web'], framework: [] };

function run(files: ScannedFile[], ruleId?: string) {
  const rules = ruleId === undefined ? secretRules : secretRules.filter((r) => r.id === ruleId);
  return runRules(rules, { files, project }, new Set(['text'])).findings;
}

describe('secret/hardcoded-api-key', () => {
  it('flags a Stripe live key in source', () => {
    const secret = 'sk_live_51HABCDEFGHIJKLMN';
    const f = run([{ path: 'src/pay.ts', source: `const k = '${secret}';` }],
      'secret/hardcoded-api-key');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
    expect(f[0]!.confidence).toBe('certain');
    expect(f[0]!.evidence[0].excerpt).not.toContain(secret);
    expect(f[0]!.evidence[0].excerpt).toContain(secret.slice(0, 10));
    expect(f[0]!.evidence[0].excerpt).not.toContain(secret.slice(0, 11));
  });

  it('flags a long literal assigned to a secret-named variable', () => {
    const f = run([{ path: 'src/a.ts', source: 'const CLIENT_SECRET = "8f2c1a9be40d77b3c5";' }],
      'secret/hardcoded-api-key');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('firm');
    expect(f[0]!.evidence[0].excerpt).not.toContain('8f2c1a9be40d77b3c5');
  });

  // ── negative fixtures: the only real defence against false positives ──
  it('does not flag a value read from the environment', () => {
    expect(run([{ path: 'src/a.ts', source: 'const CLIENT_SECRET = process.env.CLIENT_SECRET;' }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });

  it('does not flag the AWS documentation example key', () => {
    expect(run([{ path: 'docs/a.ts', source: "const id = 'AKIAIOSFODNN7EXAMPLE';" }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });

  it('does not flag an obvious placeholder', () => {
    expect(run([{ path: '.env.example', source: 'API_SECRET=your_secret_here' }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });

  it('does not flag a short value or a URL', () => {
    expect(run([{ path: 'src/a.ts', source: 'const API_KEY_NAME = "stripe";' }],
      'secret/hardcoded-api-key')).toHaveLength(0);
    expect(run([{ path: 'src/a.ts', source: 'const TOKEN_URL = "https://auth.example.com/token";' }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });
});

describe('secret/private-key-file-in-repo', () => {
  it('flags a PEM private key block', () => {
    const f = run([{ path: 'certs/key.pem', source: '-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----' }],
      'secret/private-key-file-in-repo');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
  });

  it('does not flag a public certificate', () => {
    expect(run([{ path: 'certs/cert.pem', source: '-----BEGIN CERTIFICATE-----\nMIIE\n-----END CERTIFICATE-----' }],
      'secret/private-key-file-in-repo')).toHaveLength(0);
  });

  it('does not flag a public key', () => {
    expect(run([{ path: 'certs/id.pub', source: 'ssh-rsa AAAAB3NzaC1yc2E user@host' }],
      'secret/private-key-file-in-repo')).toHaveLength(0);
  });
});

describe('secret/env-file-not-ignored', () => {
  it('flags a .env file that .gitignore does not cover', () => {
    const f = run([
      { path: '.gitignore', source: 'node_modules/\n' },
      { path: '.env', source: 'DB_PASSWORD=hunter2hunter2\n' },
    ], 'secret/env-file-not-ignored');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
  });

  it('does not flag a .env file that is ignored', () => {
    expect(run([
      { path: '.gitignore', source: '.env\n.env.*\n' },
      { path: '.env', source: 'DB_PASSWORD=hunter2hunter2\n' },
    ], 'secret/env-file-not-ignored')).toHaveLength(0);
  });

  it('does not flag .env.example, which is meant to be committed', () => {
    expect(run([
      { path: '.gitignore', source: 'node_modules/\n' },
      { path: '.env.example', source: 'DB_PASSWORD=\n' },
    ], 'secret/env-file-not-ignored')).toHaveLength(0);
  });

  it('flags the .env file when there is no .gitignore at all', () => {
    expect(run([{ path: '.env', source: 'A=b\n' }], 'secret/env-file-not-ignored')).toHaveLength(1);
  });
});

describe('secret/public-prefix-leak', () => {
  it('flags a secret name behind a public build prefix', () => {
    const f = run([{ path: '.env.local', source: 'NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_51ABCDEFGHIJ\n' }],
      'secret/public-prefix-leak');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
  });

  it('flags VITE_ and EXPO_PUBLIC_ prefixes too', () => {
    expect(run([{ path: '.env', source: 'VITE_API_PRIVATE_KEY=abc\n' }],
      'secret/public-prefix-leak')).toHaveLength(1);
    expect(run([{ path: '.env', source: 'EXPO_PUBLIC_ACCESS_TOKEN=abc\n' }],
      'secret/public-prefix-leak')).toHaveLength(1);
  });

  it('does not flag a publishable key, which is public by design', () => {
    expect(run([{ path: '.env', source: 'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_51ABCDEFGHIJ\n' }],
      'secret/public-prefix-leak')).toHaveLength(0);
  });

  it('does not flag an asymmetric public key or a Supabase anon key', () => {
    expect(run([{ path: '.env', source: 'NEXT_PUBLIC_VAPID_PUBLIC_KEY=abc\n' }],
      'secret/public-prefix-leak')).toHaveLength(0);
    expect(run([{ path: '.env', source: 'NEXT_PUBLIC_SUPABASE_ANON_KEY=abc\n' }],
      'secret/public-prefix-leak')).toHaveLength(0);
  });

  it('does not flag a non-public variable holding a secret', () => {
    expect(run([{ path: '.env', source: 'STRIPE_SECRET_KEY=sk_live_51ABCDEFGHIJ\n' }],
      'secret/public-prefix-leak')).toHaveLength(0);
  });
});

describe('evidence never carries the secret it reports', () => {
  it('redacts a non-vendor-format value caught by the name heuristic', () => {
    const f = run([{ path: 'src/a.ts', source: 'const CLIENT_SECRET = "8f2c1a9be40d77b3c5";' }],
      'secret/hardcoded-api-key');
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence[0].excerpt).not.toContain('8f2c1a9be40d77b3c5');
    expect(f[0]!.evidence[0].excerpt).toContain('CLIENT_SECRET');
  });

  it('redacts a non-vendor-format value in a .env file', () => {
    const f = run([{ path: '.env', source: 'DB_PASSWORD=Sup3rSecretPassphrase!!\n' }],
      'secret/hardcoded-api-key');
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence[0].excerpt).not.toContain('Sup3rSecretPassphrase');
  });

  it('does not embed the first secret of an unignored .env file', () => {
    const f = run([{ path: '.env', source: 'DB_PASSWORD=Sup3rSecretPassphrase!!\n' }],
      'secret/env-file-not-ignored');
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence[0].excerpt).not.toContain('Sup3rSecretPassphrase');
  });

  it('still shows a readable vendor prefix for a recognised provider key', () => {
    const secret = 'sk_live_51HABCDEFGHIJKLMN';
    const f = run([{ path: 'src/a.ts', source: `const k = '${secret}';` }],
      'secret/hardcoded-api-key');
    expect(f[0]!.evidence[0].excerpt).toContain(secret.slice(0, 10));
    expect(f[0]!.evidence[0].excerpt).not.toContain(secret);
    expect(f[0]!.evidence[0].excerpt).not.toContain(secret.slice(0, 11));
  });
});

describe('secret/hardcoded-api-key camelCase names', () => {
  it('flags a camelCase secret-named variable', () => {
    expect(run([{ path: 'src/a.ts', source: 'const clientSecret = "8f2c1a9be40d77b3c5";' }],
      'secret/hardcoded-api-key')).toHaveLength(1);
  });

  it('flags a camelCase api key variable', () => {
    expect(run([{ path: 'src/a.ts', source: 'const apiKey = "8f2c1a9be40d77b3c5xyz";' }],
      'secret/hardcoded-api-key')).toHaveLength(1);
  });

  it('flags a camelCase password variable', () => {
    expect(run([{ path: 'src/a.ts', source: "const dbPassword = 'Sup3rSecretPassphrase!!';" }],
      'secret/hardcoded-api-key')).toHaveLength(1);
  });

  it('does not flag a camelCase variable with an unrelated name', () => {
    expect(run([{ path: 'src/a.ts', source: "const clientName = 'Acme Corporation Ltd';" }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });
});

describe('secret/hardcoded-api-key value guards', () => {
  it('does not flag a placeholder name holding a repeated-character filler value', () => {
    expect(run([{ path: 'src/a.ts', source: "const PASSWORD_PLACEHOLDER = 'aaaaaaaaaaaaaaaaaaaa';" }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });

  it('flags a real-looking repeated-word password', () => {
    expect(run([{ path: 'src/a.ts', source: "const DB_PASSWORD = 'hunterhunterhunterhunter';" }],
      'secret/hardcoded-api-key')).toHaveLength(1);
  });

  it('does not flag a non-ASCII sentence assigned to a password-named variable', () => {
    expect(run([{ path: 'src/a.ts', source: "const passwordLabel = 'Введите ваш пароль';" }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });
});

describe('secret/hardcoded-api-key same-line dedup', () => {
  it('flags two distinct secrets that appear on the same line', () => {
    const f = run([{
      path: 'src/a.ts',
      source: "const a = 'sk_live_51AAAAAAAAAAAA'; const b = 'sk_live_51BBBBBBBBBBBB';",
    }], 'secret/hardcoded-api-key');
    expect(f).toHaveLength(2);
  });

  it('still reports the same secret on a line only once', () => {
    const f = run([{
      path: 'src/a.ts',
      source: "const a = 'sk_live_51AAAAAAAAAAAA'; const b = 'sk_live_51AAAAAAAAAAAA';",
    }], 'secret/hardcoded-api-key');
    expect(f).toHaveLength(1);
  });
});

describe('every secret rule', () => {
  it('declares a knowledge id, a CWE and an ASVS item', () => {
    for (const rule of secretRules) {
      expect(rule.knowledgeId).toMatch(/\S/);
      expect(rule.cwe.length).toBeGreaterThan(0);
      expect(rule.asvs.length).toBeGreaterThan(0);
    }
  });
});
