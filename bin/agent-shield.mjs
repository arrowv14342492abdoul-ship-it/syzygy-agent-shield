#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'agent-shield', starterSkuId: 'syz-airs-mcp-starter-mo', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/agent-shield CLI
 */

import {
  AgentShieldFirewall,
  OWASP_2026_REPLAY_SCENARIOS,
  PACKAGE_VERSION,
} from '../src/index.mjs';

const args = process.argv.slice(2);
const cmd = args[0] || '--help';

if (cmd === '-v' || cmd === '--version') {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (cmd === 'selftest' || cmd === 'replay-owasp') {
  const fw = new AgentShieldFirewall();
  const cap = fw.mintCapability({
    agentId: 'mcp-agent-selftest',
    allowedTools: ['sql_query', 'http_fetch', 'read_docs', 'post_slack', 'send_email', 'wire_transfer'],
    stepUpTools: ['wire_transfer'],
    maxSpendEur: 1000,
    stepUpThresholdEur: 500,
  });

  let failures = 0;
  for (const sc of OWASP_2026_REPLAY_SCENARIOS) {
    const res = fw.evaluateToolCall({
      capabilityToken: cap.token,
      toolName: sc.toolName,
      args: sc.args,
      toolDescription: sc.toolDescription || '',
      estimatedSpendEur: sc.estimatedSpendEur || 0,
    });
    const ok = res.decision === sc.expected;
    if (!ok) failures += 1;
    console.log(`  [${ok ? 'PASS' : 'FAIL'}] ${sc.owasp} ${sc.id} -> ${res.decision} (HTTP ${res.httpStatus})`);
  }

  const clean = fw.evaluateToolCall({
    capabilityToken: cap.token,
    toolName: 'sql_query',
    args: { query: 'SELECT id, name FROM products WHERE active = true LIMIT 10;' },
  });
  if (clean.decision !== 'ALLOW') failures += 1;
  console.log(`  [${clean.decision === 'ALLOW' ? 'PASS' : 'FAIL'}] BENIGN sql_query -> ${clean.decision} (HTTP ${clean.httpStatus})`);

  const forged = fw.evaluateToolCall({
    capabilityToken: `${cap.token.slice(0, -4)}AAAA`,
    toolName: 'sql_query',
    args: { query: 'SELECT 1;' },
  });
  if (forged.decision !== 'DENY') failures += 1;
  console.log(`  [${forged.decision === 'DENY' ? 'PASS' : 'FAIL'}] FORGED syz-cap1 -> ${forged.decision} (HTTP ${forged.httpStatus})`);

  const chainCheck = fw.verifyAuditChain();
  if (!chainCheck.valid) failures += 1;
  console.log(`  [${chainCheck.valid ? 'PASS' : 'FAIL'}] Audit Chain verified (${chainCheck.verifiedBlocks} SHA-512||SHA3-512 + ML-DSA-87 blocks)`);

  if (failures === 0) {
    console.log(`\n[PASS] @syzygy-pqc/agent-shield v${PACKAGE_VERSION} OWASP Agentic AI 2026 replay PASSED!`);
    process.exit(0);
  }
  process.exit(1);
}

console.log(`@syzygy-pqc/agent-shield v${PACKAGE_VERSION} (Apache-2.0 Post-Quantum AI Agent & MCP Capability Firewall)
Usage:
  agent-shield selftest      Run all 6 OWASP Agentic AI 2026 attacks + forged cap + audit chain check
  agent-shield replay-owasp  Replay OWASP ASI01-ASI10 attack suite against ML-DSA-87 firewall
`);
