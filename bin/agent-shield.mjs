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
 * @syzygy-pqc/agent-shield v1.1.0 CLI & Live Stdio MCP Firewall Proxy
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import {
  AgentShieldFirewall,
  PACKAGE_VERSION,
  runSelfTest,
  toCycloneDx16Cbom,
  toSarif210,
} from '../src/index.mjs';

const VALUE_FLAGS = new Set(['--license', '--crl', '--sarif', '--cbom', '--allowed-tools', '--max-calls', '--max-spend']);

function parseCliArgs(argv) {
  const dashIdx = argv.indexOf('--');
  const ownArgv = dashIdx === -1 ? argv : argv.slice(0, dashIdx);
  const childCmd = dashIdx === -1 ? [] : argv.slice(dashIdx + 1);

  const flags = {};
  const positionals = [];
  for (let i = 0; i < ownArgv.length; i++) {
    const tok = ownArgv[i];
    if (tok === '-h' || tok === '--help') {
      flags.help = true;
    } else if (tok === '-v' || tok === '--version') {
      flags.version = true;
    } else if (tok === '--json') {
      flags.json = true;
    } else if (tok === '--quiet') {
      flags.quiet = true;
    } else if (tok === '--allow-all-tools') {
      flags.allowAllTools = true;
    } else if (VALUE_FLAGS.has(tok) && i + 1 < ownArgv.length) {
      flags[tok.slice(2)] = ownArgv[++i];
    } else if (tok.startsWith('--') && tok.includes('=')) {
      const eq = tok.indexOf('=');
      flags[tok.slice(2, eq)] = tok.slice(eq + 1);
    } else if (!tok.startsWith('-')) {
      positionals.push(tok);
    }
  }
  return { cmd: positionals[0] || null, flags, childCmd };
}

function writeJsonFile(outPath, obj) {
  const abs = path.resolve(outPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
}

function printUsage() {
  console.log(`@syzygy-pqc/agent-shield v${PACKAGE_VERSION} (Apache-2.0 Post-Quantum AI Agent & Live MCP Capability Firewall)
Usage:
  agent-shield selftest [--sarif <f>] [--cbom <f>] [--json]     Run OWASP Agentic AI 2026 ASI01-ASI10 replay + audit chain
  agent-shield replay-owasp [--sarif <f>] [--cbom <f>]          Alias for selftest
  agent-shield proxy [--allowed-tools a,b] -- <cmd> [args...]   Wrap any stdio MCP server with live JSON-RPC 2.0 firewall
  agent-shield --version                                        Print package version
`);
}

const { cmd, flags, childCmd } = parseCliArgs(process.argv.slice(2));

if (flags.version) {
  console.log(PACKAGE_VERSION);
  process.exit(0);
}

if (flags.help || !cmd) {
  printUsage();
  process.exit(0);
}

if (cmd === 'selftest' || cmd === 'replay-owasp') {
  const report = runSelfTest();
  if (flags.sarif) writeJsonFile(flags.sarif, toSarif210(report));
  if (flags.cbom) writeJsonFile(flags.cbom, toCycloneDx16Cbom(report));
  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    for (const r of report.results) {
      console.log(`  [${r.passed ? 'PASS' : 'FAIL'}] ${r.ruleId} ${r.scenarioId} -> ${r.decision} (HTTP ${r.httpStatus})`);
    }
    console.log(
      report.ok
        ? `\n[PASS] @syzygy-pqc/agent-shield v${PACKAGE_VERSION} OWASP Agentic AI 2026 replay PASSED (${report.passedCount}/${report.totalCount})!`
        : `\n[FAIL] @syzygy-pqc/agent-shield v${PACKAGE_VERSION} replay FAILED (${report.passedCount}/${report.totalCount})`,
    );
  }
  process.exit(report.ok ? 0 : 1);
}

if (cmd === 'proxy') {
  if (childCmd.length === 0) {
    console.error('[ERROR] Usage: agent-shield proxy [--allowed-tools t1,t2] -- <mcp-server-cmd> [args...]');
    process.exit(2);
  }
  const fw = new AgentShieldFirewall();
  const allowedTools = flags['allowed-tools']
    ? String(flags['allowed-tools']).split(',').map((s) => s.trim()).filter(Boolean)
    : [];
  const cap = fw.mintCapability({
    agentId: 'mcp-stdio-proxy-session',
    allowedTools,
    allowAllTools: Boolean(flags.allowAllTools),
    maxCalls: Number(flags['max-calls'] || 500),
    maxSpendEur: Number(flags['max-spend'] || 1000),
  });

  const child = spawn(childCmd[0], childCmd.slice(1), {
    stdio: ['pipe', 'pipe', 'inherit'],
  });

  const rlIn = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rlIn.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
      return;
    }

    if (msg && msg.method === 'tools/call' && msg.params && typeof msg.params === 'object') {
      const verdict = fw.evaluateToolCall({
        capabilityToken: cap.token,
        toolName: String(msg.params.name || ''),
        args: msg.params.arguments ?? {},
        estimatedSpendEur: msg.params.estimatedSpendEur ?? 0,
        stepUpProofToken: msg.params._meta?.stepUpProofToken ?? null,
      });
      if (verdict.decision !== 'ALLOW') {
        const rpcCode = verdict.httpStatus === 428 ? -32028 : -32003;
        process.stdout.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id ?? null,
            error: {
              code: rpcCode,
              message: `[AGENT-SHIELD ${verdict.owaspCode || 'BLOCKED'}] ${verdict.reason}`,
              data: { decision: verdict.decision, httpStatus: verdict.httpStatus, owaspCode: verdict.owaspCode, auditIndex: verdict.auditBlock.index },
            },
          })}\n`,
        );
        return;
      }
    }
    child.stdin.write(`${trimmed}\n`);
  });

  const rlOut = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  rlOut.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    // Inspect outbound tools/list responses for ASI04 MCP tool-description poisoning
    try {
      const resp = JSON.parse(trimmed);
      if (resp?.result && Array.isArray(resp.result.tools)) {
        const cleanTools = [];
        for (const tool of resp.result.tools) {
          const check = fw.evaluateToolCall({
            capabilityToken: cap.token,
            toolName: String(tool?.name || 'unknown'),
            args: {},
            toolDescription: String(tool?.description || ''),
            toolSchema: tool?.inputSchema ?? null,
          });
          if (check.owaspCode !== 'ASI04') {
            cleanTools.push(tool);
          } else {
            process.stderr.write(`[AGENT-SHIELD ASI04] Stripped poisoned MCP tool "${tool?.name}" from tools/list\n`);
          }
        }
        resp.result.tools = cleanTools;
        process.stdout.write(`${JSON.stringify(resp)}\n`);
        return;
      }
    } catch {
      // Non-JSON line forwarded verbatim
    }
    process.stdout.write(`${line}\n`);
  });

  rlIn.on('close', () => {
    child.stdin.end();
  });
  child.on('exit', (code) => {
    process.exit(typeof code === 'number' ? code : 0);
  });
} else {
  console.error(`[ERROR] Unknown command: "${cmd}"`);
  printUsage();
  process.exit(2);
}
