# `@syzygy-pqc/agent-shield`

**Apache-2.0 Post-Quantum Capability Firewall (`syz-cap1.*` · FIPS 204 `ML-DSA-87`) for AI Agents & MCP Servers** — defeating **OWASP Top 10 for Agentic Applications 2026 (`ASI01`–`ASI10`)** deterministically **outside** the LLM context window.

Built by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Standalone US Entity).

---

## Why Capability Firewalls Beat Prompt Guardrails

Prompt-based guardrails run inside or beside the same untrusted LLM reasoning loop. `@syzygy-pqc/agent-shield` enforces **cryptographically signed, least-privilege `syz-cap1.*` capability tokens (FIPS 204 `ML-DSA-87`)** at the tool-execution boundary:

- **ASI01 (Goal Hijack / Indirect Prompt Injection):** Blocked deterministically on tool args.
- **ASI02 (Tool Misuse):** Blocks destructive SQL (`DROP TABLE`, `TRUNCATE`, unbounded `DELETE`) & SSRF (`169.254.169.254` AWS IMDS, loopback, `file://`).
- **ASI03 (Identity & Privilege Abuse):** Rejects forged/expired/out-of-scope `syz-cap1.*` capabilities.
- **ASI04 (MCP Tool Poisoning):** Inspects MCP tool schemas & descriptions for hidden `<IMPORTANT>` prompt injections.
- **ASI05 (Unexpected Code Execution):** Blocks shell metacharacters, command chaining & reverse shells.
- **ASI06 (Secret Exfiltration / DLP):** Blocks AWS IAM keys, PEM private keys, npm/GitHub/Polar tokens from outbound payloads.
- **ASI08–ASI10 (Runaway Budgets & Human-in-the-Loop):** Enforces call/spend budgets, triggers **HTTP `428 STEP_UP_REQUIRED`** for high-impact tools (wire transfers, production deletes) requiring WebAuthn/AEGIS-SIGIL passkey co-signature, and appends every verdict to a **tamper-evident `SHA-512 || SHA3-512 + ML-DSA-87` audit chain**.

---

## Quick Start

```bash
# Run live OWASP Agentic AI 2026 6-attack replay + audit chain verification
npx @syzygy-pqc/agent-shield selftest

# Install into your MCP server or Express gateway
npm install @syzygy-pqc/agent-shield
```

```js
import express from 'express';
import { AgentShieldFirewall } from '@syzygy-pqc/agent-shield';

const firewall = new AgentShieldFirewall();
const cap = firewall.mintCapability({
  agentId: 'finance-copilot',
  allowedTools: ['sql_query', 'wire_transfer'],
  stepUpTools: ['wire_transfer'],
  maxCalls: 50,
  maxSpendEur: 500,
});

const app = express();
app.use(express.json());
app.post('/mcp/tools/call', firewall.expressMiddleware(), (req, res) => {
  res.json({ ok: true, auditBlock: req.agentShieldVerdict.auditBlock.index });
});
```

---

## License

Apache License 2.0
