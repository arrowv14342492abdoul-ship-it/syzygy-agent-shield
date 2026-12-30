# Security Policy — `@syzygy-pqc/agent-shield`

## Supported Versions

`@syzygy-pqc/agent-shield` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Standalone EU Entity · Netherlands)** and **Syzygy Defense, Inc. (Independent Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.x` | Yes | Hardened release: cryptographic `syz-stepup1.*` ML-DSA-87 step-up proofs (removes spoofable boolean header), fail-closed `allowedTools`, real MCP JSON-RPC `tools/call` parsing, 64 KB cap, bounded LRU maps, hardened linear-time scanners, official OWASP Agentic 2026 `ASI01–ASI10` mapping, live MCP stdio proxy, SARIF 2.1.0 & CycloneDX 1.6 CBOM |
| `< 1.1.0` | No | Upgrade to `1.1.0` or later (fixes step-up header spoof, empty `allowedTools` wildcard, `NaN` spend bypass, and multiline/encoding scanner bypasses) |

## Cryptographic & Supply-Chain Transparency

1. **Single Audited PQC Dependency (`deps=1`)**: Depends strictly on `@noble/post-quantum` (`^0.8.0`) plus Node.js built-ins (`node:crypto`, `node:child_process`, `node:readline`, `node:fs`, `node:path`) for portable NIST FIPS 204 `ML-DSA-87` (`pk=2,592 B`, `sk=4,896 B`, `sig=4,627 B`) capability tokens, step-up proofs, inter-agent envelopes, and tamper-evident `SHA-512 || SHA3-512 + ML-DSA-87` audit chains.
2. **Pre-Bundled GitHub Action (`dist/action.mjs`)**: Bundles `@noble/post-quantum` directly into `dist/action.mjs` so external GitHub Actions runners execute offline without `npm install` or `ERR_MODULE_NOT_FOUND`.
3. **Fail-Closed Design**: Enforces 64 KB payload cap (`HTTP 413`), rejects empty `allowedTools` unless explicitly opted in (`allowAllTools: true`), enforces finite non-negative spend values and numeric expiry timestamps, and uses `crypto.timingSafeEqual` during audit-chain verification.
4. **Offline Operation**: Zero outbound telemetry or network calls during capability/firewall evaluation.

## Reporting a Vulnerability

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities or scanner bypasses.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syzygy-agent-shield/security/advisories/new`
   or email `security@syzygy-pqc.eu`.
3. Include affected `@syzygy-pqc/agent-shield` version, Node.js version, and a minimal sanitized reproduction payload.
4. Target SLA: acknowledgment within **48 hours**; verified patch + regression tests within **7 days** for critical findings.
