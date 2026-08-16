export { scanProject, type ScanOptions, VERSION } from './scan.js';
export { saveScan, loadScan, loadLastScan, paginate } from './scanstore.js';
export { loadKnowledge, freshnessReport, ageInDays, KNOWLEDGE_DIR } from './knowledge.js';
export { verifyFixes, type VerifyResult } from './verify.js';
export { detectIdiom, type ProjectIdiom } from './idiom.js';
export { remediationPlan, type RemediationPlan, type RemediationStep } from './remediation.js';
export { buildToolHandlers, createServer } from './mcp.js';
export { runCli } from './cli.js';
export {
  threatModel, deepReviewProtocol, REVIEW_AREAS,
  type ThreatModel, type ReviewProtocol, type ReviewArea,
} from './advisory.js';
