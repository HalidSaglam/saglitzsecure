import type { Rule } from '../registry.js';
import { appleRules } from './apple.js';
import { configRules } from './config.js';
import { depsRules } from './deps.js';
import { headerRules } from './headers.js';
import { secretRules } from './secrets.js';
import { transportRules } from './transport.js';

/**
 * Faz 0'ın tamamı. Bir kuralın burada olmaması, hiç çalışmaması demektir —
 * bu yüzden yeni bir kural eklerken tek yapılacak iş onu bu listeye koymaktır.
 */
export const allRules: Rule[] = [
  ...secretRules,
  ...headerRules,
  ...transportRules,
  ...configRules,
  ...appleRules,
  ...depsRules,
];

export const ruleById: ReadonlyMap<string, Rule> = new Map(allRules.map((r) => [r.id, r]));

export { appleRules, configRules, depsRules, headerRules, secretRules, transportRules };
