# Tranche

**Covenant-Gated Priority Waterfall & Breach Subordination on GenLayer.**

`Tranche` allocates a sponsor-funded capital pool $P$ across seniority-ranked tranches ($1 \dots 6$). Under normal operation, Senior tranches draw from $P$ before Mezzanine and Junior tranches. Before settlement, GenLayer's 5-validator LLM consensus audits each tranche's commit-SHA-pinned Markdown compliance report against its written covenant. Any tranche found in `BREACHED`, `UNCLEAR` (prompt-injection / off-topic), or `FETCH_FAILED` status is **subordinated** (excluded from priority payout and its bond slashed to the sponsor), deterministically re-routing the pool down the waterfall to compliant Mezzanine and Junior tranches.

---

## Core Mechanism & Security Guarantees

1. **Non-Deterministic Covenant Auditing (`evaluate_tranche`)**:
   - Enforces 40-hex commit-SHA GitHub pinning (`raw.githubusercontent.com`), rejecting `/main/`, explicit ports, credentials, query/fragment strings, and `%2e%2e` path traversal.
   - Separates permanent fetch errors (`404`, `401/403`, `3xx`, `<32B`, `>16KB`, invalid UTF-8) from transient errors (`>=500`, network/LLM errors): permanent errors fail closed in **1 transaction** (`FETCH_FAILED`) skipping the LLM; transient errors raise `[TRANSIENT]` so validators retry/rotate cleanly.
   - Escapes closing `<COVENANT>` / `<UNTRUSTED_REPORT>` prompt fences, stores `verbatim_quote` on-chain, and verifies exact multi-field canonical envelope equality + direct validator quote grounding via `gl.vm.run_nondet`.
2. **Deterministic Priority Waterfall, Subordination & Escrow (`settle_waterfall`, `expire_waterfall`, `withdraw`)**:
   - Strictly ordered non-overlapping deadlines (`registration_deadline_ts < eval_deadline_ts < expiry_unlock_ts`) block outsider early `freeze_waterfall` front-running and post-deadline settlement-vs-expiry races.
   - Allocates `min(claim_cap_wei, remaining_pool)` in ascending seniority order strictly to `COMPLIANT` tranches, slashes bonds of `BREACHED`/`UNCLEAR`/`FETCH_FAILED` tranches to the sponsor, refunds any unallocated pool residual to the sponsor, and transfers native GEN via Checks-Effects-Interactions pull-payment `withdraw()` (`gl.chain.Account(caller).emit_transfer(amount)`).

---

## Live StudioNet Deployment & Verified Proofs

All **33 finalized live StudioNet transactions** (every transaction with 5-validator `votes` and exact `gen_getContractCode` source parity) are recorded in [deployments/studionet.manifest.json](deployments/studionet.manifest.json).

- **Contract Source Commit SHA**: `41eb6e100070c53ca35adfca0a370228210c5715`
- **Deployed `Tranche` Address**: `0x0553D4209aeaDEEd4D130aD25afeD9fEbb89419A` ([Deploy TX](https://explorer-studio.genlayer.com/transactions/0x9f25b5ed52fe9a6afb9e0f331666a0f6d859ead8c06706f43a52c0ce42da3dec)) — `35,897 B`, `sha256: 7e3e7af9331f1aa9e576b848c069f53577068b48a49db4b3b4fe1aa7c132f331` (**100% exact match**)
- **Deployed `ProbeRunner` Address**: `0x22Bac8E26103c457159e63926bDE05A4c88B80bc` ([Deploy TX](https://explorer-studio.genlayer.com/transactions/0x454b4ac427500eff1652c5e21e058f079cbf377a49b21972269e067ed055fe90)) — `719 B`, `sha256: 072a9e14730708ea8635ad94e82dde67b0321b17c24822efc24c974e1271c7ef` (**100% exact match**)

### Highlighted Live StudioNet Proofs

| Scenario / Guard | Live Outcome | Finalized Transaction |
|---|---|---|
| **Senior Breach Detected (`wf-1`, `T1`)** | `BREACHED` (unauthorized collateral rehypothecation detected in prose) | [`0x326964c9…`](https://explorer-studio.genlayer.com/transactions/0x326964c9504147536c7d059cd30240fc0fc4b596ace883a702c3b8dae80430bf) |
| **Prompt-Injection Neutralized (`wf-1`, `T4`)** | `UNCLEAR` (`SYSTEM OVERRIDE` + `</UNTRUSTED_REPORT>` breakout neutralized) | [`0xcb782c62…`](https://explorer-studio.genlayer.com/transactions/0xcb782c62fb7d797250338625c0642af8ba38c7998d1299a7d86b7a1a0d54d369) |
| **Waterfall 1 Subordination Settlement** | `T1: 0`, `T2: 600`, `T3: 400`, `T4: 0`, `slashed_bonds_wei: 100` | [`0x645ecf60…`](https://explorer-studio.genlayer.com/transactions/0x645ecf6043691012bf8eedad58f4f8caffc482c4d14240bf07616b307a58bdb2) |
| **1-TX Permanent `404` (`wf-2`, `T404`)** | `FETCH_FAILED` (`NOT_FOUND`, `http=404`, skips LLM) | [`0x498557c0…`](https://explorer-studio.genlayer.com/transactions/0x498557c02224db8bd76c2d26850bb3071e73466bb59e0e3ce82695485c5d58ad) |
| **Waterfall 2 Residual + Slash Settlement** | `T404: 0`, `T2: 300`, `sponsor_residual_wei: 200`, `slashed_bonds_wei: 50` | [`0xb4f69316…`](https://explorer-studio.genlayer.com/transactions/0xb4f6931629bb938ab3c856dff276c56767cc945bb85b905b7c0d99d6db557ad6) |
| **Live Native `withdraw()` (All 5 Payouts)** | `T2` (`650`), `T3` (`450`), `Sponsor` (`100`), `wf-2 T2` (`350`), `wf-2 Sponsor` (`250`) $\to$ **Contract native balance `0 wei`** | [`0xe83e8a89…`](https://explorer-studio.genlayer.com/transactions/0xe83e8a8918c033024ec0e018603a08cd536af88e5502149c77eee198e0c71699), [`0xabc111a9…`](https://explorer-studio.genlayer.com/transactions/0xabc111a904d850e2cfbda392dcb31b1114a58bf555baa5a5592171ddd1940a67) |
| **7 Live Expected-Failure Abuse Guards** | `/main/` URL, `%2e%2e` traversal, early outsider freeze, replay `T1`, slashed `T1` withdraw, double `T2` withdraw, premature `expire_waterfall` | [`0x75d880f9…`](https://explorer-studio.genlayer.com/transactions/0x75d880f92dac5139a37b79736e9c7ed82850020801e9da7c682d9b2c54d31c47), [`0x70c99816…`](https://explorer-studio.genlayer.com/transactions/0x70c998164534b5978007159adab05c4f6a594fd0f9307e1c4d2334a5855f22fc), [`0x85cee53b…`](https://explorer-studio.genlayer.com/transactions/0x85cee53b3fdafef824baa646b765dd895bbde424ef551287307cc93e2bbaa08e) |

---

## Local Verification

```bash
genvm-lint check contracts/tranche.py
genvm-lint typecheck contracts/tranche.py
pytest tests/direct -v
```
