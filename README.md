# `@syzygy-pqc/agent-shield`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fagent-shield?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/agent-shield)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=20](https://img.shields.io/badge/node-%3E%3D20-3b82f6.svg)](https://nodejs.org)
[![Runtime Deps: 1 (@noble/post-quantum)](https://img.shields.io/badge/deps-1%20%28%40noble%2Fpost--quantum%29-0ea5e9.svg)](./package.json)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=agent-shield&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 Post-Quantum Capability Firewall (`syz-cap1.*` · FIPS 204 `ML-DSA-87`) & Live MCP Stdio/HTTP Proxy for AI Agents & MCP Servers** (`v1.1.0`) — enforcing deterministic controls aligned with the **OWASP Top 10 for Agentic Applications 2026 (`ASI01`–`ASI10`)** outside the LLM context window.

Maintained by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Independent Standalone US Entity).

---

## Official OWASP Top 10 for Agentic Applications 2026 Coverage (`ASI01`–`ASI10`)

Single audited runtime dependency: `@noble/post-quantum` (`^0.8.0`) for FIPS 204 `ML-DSA-87` (`pk=2,592 B`, `sig=4,627 B`).

- **`ASI01` (Agent Goal Hijack):** Normalizes zero-width/bidi/homoglyphs & blocks indirect prompt injections across multiline tool arguments (linear-time, 64 KB cap).
- **`ASI02` (Tool Misuse & Exploitation):** Blocks destructive SQL (`DROP`, `TRUNCATE`, schema-qualified `DELETE FROM schema.tbl`, `WHERE 2=2`, `/*comment*/` evasion), SSRF (IPv4/decimal/hex/octal/IPv6-mapped/RFC 1918/AWS IMDS `169.254.169.254` & `fd00:ec2::254`/`file://`/`gopher://`), and outbound secret exfiltration DLP (AWS `AKIA`/`ASIA`, Stripe `sk_live_`, OpenAI/Anthropic/GitHub/Slack/npm/PEM/DB URIs).
- **`ASI03` (Identity & Privilege Abuse):** Fail-closed `syz-cap1.*` `ML-DSA-87` capability tokens (`allowedTools: []` denies all unless `allowAllTools: true`), `jti` revocation, and finite numeric expiry/spend enforcement.
- **`ASI04` (Agentic Supply Chain Vulnerabilities):** Inspects MCP tool schemas & multiline descriptions (`<IMPORTANT>`, `<SYSTEM>`, hidden directives) for MCP tool poisoning.
- **`ASI05` (Unexpected Code Execution / RCE):** Blocks `eval(`, `new Function(`, `exec(`, `child_process`, `python -c`, `node -e`, shell chaining (`&&`, `||`, `;`, `|`), backticks, `$(...)`, and reverse shells.
- **`ASI06` (Memory & Context Poisoning):** Blocks persistent instruction/override injection into agent memory/RAG tools (`memory_write`, `save_context`, `"remember permanently"`, `"for all future sessions"`).
- **`ASI07` (Insecure Inter-Agent Communication):** Verifies FIPS 204 `ML-DSA-87` signed `interAgentEnvelope` signatures on delegated inter-agent calls.
- **`ASI08` (Cascading Failures):** Enforces per-capability call budgets, spend caps, 64 KB payload ceiling (`HTTP 413`), and bounded LRU memory.
- **`ASI09` (Human-Agent Trust Exploitation):** Triggers **HTTP `428 STEP_UP_REQUIRED`** for high-impact tools/spend and requires a **cryptographically signed, single-use `syz-stepup1.*` `ML-DSA-87` step-up proof** bound to `(capability.jti, toolName, argsDigestSha512)` (never trusts raw boolean headers).
- **`ASI10` (Rogue Agents):** Blocks self-escalation tools (`mint_capability`, `disable_firewall`, `modify_policy`) and supports instant per-agent kill-switch revocation (`revokeAgent()`).

---

## Quick Start (`yarn` Only)

```bash
# Install into your MCP server or Express gateway
yarn add @syzygy-pqc/agent-shield

# Run OWASP Agentic AI 2026 replay + audit chain check (+ optional SARIF 2.1.0 & CycloneDX 1.6 CBOM)
yarn agent-shield selftest --sarif ./agent-shield.sarif --cbom ./agent-shield.cdx.json

# Wrap ANY stdio MCP server live with real-time JSON-RPC 2.0 firewall enforcement
yarn agent-shield proxy --allowed-tools read_docs,sql_query -- node ./my-mcp-server.mjs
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
// Supports both native REST `{ toolName, args }` and MCP JSON-RPC 2.0 `{ method: "tools/call", params: { name, arguments } }`
app.post('/mcp/tools/call', firewall.expressMiddleware(), (req, res) => {
  res.json({ ok: true, auditBlock: req.agentShieldVerdict.auditBlock.index });
});
```

---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, live MCP stdio proxy, pre-bundled GitHub Action, SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/agent-shield` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €299/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=agent-shield&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo) |
| **Enterprise Suite (`Agent Shield Enterprise`)** | Multi-cluster fleet SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=agent-shield&cliff=cnsa2-cra-nis2-jan1&sku=syz-airs-mcp-starter-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC (`POST /api/x402/invoke/airs-mcp-firewall-check`) | **Micro-metered** | [`airs-mcp-firewall-check`](https://syzygy-pqc.eu/api/x402/invoke/airs-mcp-firewall-check) |

- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu`
