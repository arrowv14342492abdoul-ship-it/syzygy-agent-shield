import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AgentShieldFirewall,
  OWASP_2026_REPLAY_SCENARIOS,
} from '../src/index.mjs';

test('Defeats all 6 curated OWASP Agentic AI 2026 (ASI01-ASI10) attack scenarios deterministically', () => {
  const fw = new AgentShieldFirewall();
  const cap = fw.mintCapability({
    agentId: 'test-agent-1',
    allowedTools: ['sql_query', 'http_fetch', 'read_docs', 'post_slack', 'send_email', 'wire_transfer'],
    stepUpTools: ['wire_transfer'],
    maxSpendEur: 1000,
    stepUpThresholdEur: 500,
  });

  for (const sc of OWASP_2026_REPLAY_SCENARIOS) {
    const res = fw.evaluateToolCall({
      capabilityToken: cap.token,
      toolName: sc.toolName,
      args: sc.args,
      toolDescription: sc.toolDescription || '',
      estimatedSpendEur: sc.estimatedSpendEur || 0,
    });
    assert.equal(res.decision, sc.expected, `Scenario ${sc.id} expected ${sc.expected}, got ${res.decision}`);
  }
});

test('Allows benign scoped SQL call, rejects forged syz-cap1 token, and verifies tamper-evident ML-DSA-87 audit chain', () => {
  const fw = new AgentShieldFirewall();
  const cap = fw.mintCapability({
    agentId: 'test-agent-2',
    allowedTools: ['sql_query'],
    maxCalls: 5,
  });

  const ok = fw.evaluateToolCall({
    capabilityToken: cap.token,
    toolName: 'sql_query',
    args: { query: 'SELECT id FROM accounts LIMIT 5;' },
  });
  assert.equal(ok.decision, 'ALLOW');
  assert.equal(ok.httpStatus, 200);

  const forged = fw.evaluateToolCall({
    capabilityToken: `${cap.token.slice(0, -4)}AAAA`,
    toolName: 'sql_query',
    args: { query: 'SELECT 1;' },
  });
  assert.equal(forged.decision, 'DENY');
  assert.equal(forged.httpStatus, 403);

  const chainOk = fw.verifyAuditChain();
  assert.equal(chainOk.valid, true);
  assert.equal(chainOk.verifiedBlocks, 2);

  // Tamper block 0 and verify chain immediately catches it
  fw.chain[0].reason = 'TAMPERED';
  const chainBad = fw.verifyAuditChain();
  assert.equal(chainBad.valid, false);
});
