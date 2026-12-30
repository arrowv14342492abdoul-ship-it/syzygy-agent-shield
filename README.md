# `@syzygy-pqc/agent-shield`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fagent-shield?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/agent-shield)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=agent-shield&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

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
yarn agent-shield selftest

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

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/agent-shield` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €299/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=agent-shield&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo) |
| **Enterprise Suite (`Agent Shield Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=agent-shield&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/airs-mcp-firewall-check`) | **Micro-metered** | [`airs-mcp-firewall-check`](https://syzygy-pqc.eu/api/x402/invoke/airs-mcp-firewall-check) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
