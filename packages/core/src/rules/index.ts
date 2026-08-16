import type { Rule } from '../registry.js';
import { appleRules } from './apple.js';
import { configRules } from './config.js';
import { depsRules } from './deps.js';
import { headerRules } from './headers.js';
import { secretRules } from './secrets.js';
import { transportRules } from './transport.js';

/**
 * All of phase 0. A rule that is not here does not run at all — so adding a new
 * rule means exactly one thing: putting it in this list.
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
