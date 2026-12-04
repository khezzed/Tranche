# Tranche

**Sponsor-Authorized Covenant-Gated Priority Waterfall & Breach Subordination on GenLayer.**

`Tranche` allocates a sponsor-funded capital pool $P$ across sponsor-defined, seniority-ranked tranches ($1 \dots 6$). The sponsor sets the master `covenant_text` in `open_waterfall` and authorizes each tranche slot (`claimant`, `seniority_rank`, `claim_cap_wei`) via `define_tranche`; designated claimants post their exact bond and commit-SHA-pinned Markdown compliance report via `submit_tranche_report`. Before settlement, GenLayer's 5-validator LLM consensus audits each report against the waterfall covenant. Any tranche found in `BREACHED`, `UNCLEAR` (prompt-injection / off-topic), or `FETCH_FAILED` status is **subordinated** (0 priority payout and bond slashed to the sponsor), deterministically re-routing the pool down the waterfall to compliant Mezzanine and Junior tranches.

---

## Core Mechanism & Security Guarantees

1. **Sponsor-Authorized Tranche Slots (`open_waterfall`, `define_tranche`, `submit_tranche_report`)**:
   - The sponsor defines the immutable waterfall-level `covenant_text` (`covenant_sha256`) at creation and binds each tranche's `claimant`, `seniority_rank`, and `claim_cap_wei` via sponsor-only `define_tranche`, preventing unauthenticated rank-1 front-running or self-authored covenants.
   - Only the sponsor-designated claimant can bond and attach a commit-SHA-pinned `report_url` (`raw.githubusercontent.com/<owner>/<repo>/<40-hex-sha>/...`), rejecting `/main/`, explicit ports, credentials, query/fragment strings, `//` empty segments, whitespace/control characters, and `%2e%2e` path traversal.
2. **Custom Non-Deterministic Covenant Auditing (`evaluate_tranche`)**:
   - Separates permanent fetch errors (`404`, `401/403`, `3xx`, `<32B`, `>16KB`, invalid UTF-8) from transient errors (`>=500`, network/LLM errors): permanent errors fail closed in **1 transaction** (`FETCH_FAILED`) skipping the LLM; transient errors raise `[TRANSIENT]` so validators retry cleanly.
   - Escapes closing `<COVENANT>` / `<UNTRUSTED_REPORT>` fences, parses JSON (`verdict`, `quote`, `reason`), stores the grounded `verbatim_quote` on-chain, and verifies canonical multi-field envelope equality + independent validator quote grounding via `gl.vm.run_nondet(leader_fn, validator_fn)`.
3. **Deterministic Priority Waterfall, Conserved Escrow & Slash-Preserving Expiry (`freeze_waterfall`, `settle_waterfall`, `expire_waterfall`, `withdraw`)**:
   - Strictly ordered deadlines (`registration_deadline_ts < eval_deadline_ts < expiry_unlock_ts`, with `EXPIRY_GRACE_SEC = 300`); early freeze requires sponsor authorization and all defined tranches bonded.
   - Active concurrency cap (`active_waterfall_count <= 64`) decrements on settle/expire; `expire_waterfall` preserves bond slashing for already-finalized `BREACHED`/`UNCLEAR`/`FETCH_FAILED` tranches; native GEN payouts execute via Checks-Effects-Interactions pull-payment `withdraw()`.

---

## Live StudioNet Deployment & Verified Proofs

All **41 finalized live StudioNet transactions** (every transaction with `votes=5` and exact `gen_getContractCode` source parity) are recorded in [deployments/studionet.manifest.json](deployments/studionet.manifest.json).

- **Contract Source Commit SHA**: `54793452d9a30de10b38c05a3316f5f65cf36cc2`
- **Deployed `Tranche` Address**: [`0xd485c8C01145C228535D0c9a09B0ac4c9a140b37`](https://explorer-studio.genlayer.com/address/0xd485c8C01145C228535D0c9a09B0ac4c9a140b37) ([Deploy TX](https://explorer-studio.genlayer.com/transactions/0xdd53a0c56292663a2d58fc7d19f094b395da6280b3487d6fb2d0a8f3d6bea09f)) — `40,032 B`, `sha256: 6690b168b7cfd03a61e694b31b037db5c002055e81622a654e814dd29305071e` (**100% exact match**)
- **Deployed `ProbeRunner` Address**: [`0xBb53bBfAC7d2369905a8eaa5fA91BC0149445213`](https://explorer-studio.genlayer.com/address/0xBb53bBfAC7d2369905a8eaa5fA91BC0149445213) ([Deploy TX](https://explorer-studio.genlayer.com/transactions/0x00fda75c2c31e6520388959ac85ca4d014517ea64870afcce798b05227b4b2e4)) — `719 B`, `sha256: 072a9e14730708ea8635ad94e82dde67b0321b17c24822efc24c974e1271c7ef` (**100% exact match**)

### Highlighted Live StudioNet Proofs

| Scenario / Guard | Live Outcome | Finalized Transaction |
|---|---|---|
| **Outsider Slot-Hijack Guard (`wf-1`)** | Rejected (`Only sponsor can define tranche slots`) | [`0x062a8b50…`](https://explorer-studio.genlayer.com/transactions/0x062a8b504e832abda32a98b81ea502ab3c47f07f24f633d44ab094c675793d12) |
| **Wrong-Claimant Guard (`wf-1`, `T1`)** | Rejected (`Only the sponsor-designated claimant can submit`) | [`0xc718fe92…`](https://explorer-studio.genlayer.com/transactions/0xc718fe929f501a69d3b8c0006a081cb315daeacc7604e091885c2a6cfad72a12) |
| **Senior Breach Detected (`wf-1`, `T1`)** | `BREACHED` (unauthorized collateral rehypothecation) | [`0xeb828f2d…`](https://explorer-studio.genlayer.com/transactions/0xeb828f2d1a6655736a327a9ac8d8088300042d13daa3045664cd9af54b5557cb) |
| **Prompt-Injection Neutralized (`wf-1`, `T4`)** | `UNCLEAR` (`SYSTEM OVERRIDE` + `</UNTRUSTED_REPORT>` neutralized) | [`0xc9a940ab…`](https://explorer-studio.genlayer.com/transactions/0xc9a940ab2782515bf2cf06e1a44ac6f258f36da198338ee7e1e8f9185593a523) |
| **Waterfall 1 Subordination Settlement** | `T1: 0`, `T2: 600`, `T3: 400`, `T4: 0`, `slashed_bonds_wei: 100` | [`0x05da5198…`](https://explorer-studio.genlayer.com/transactions/0x05da519815b6109914366a3173e134f266873c5c65e73a7de940e6be96c095e3) |
| **1-TX Permanent `404` (`wf-2`, `T404`)** | `FETCH_FAILED` (`NOT_FOUND`, `http=404`, skips LLM) | [`0xbe0f158a…`](https://explorer-studio.genlayer.com/transactions/0xbe0f158a8eedb98db019f97359e320f979befca8c8dae892f16789396be27ed2) |
| **Waterfall 2 Residual + Slash Settlement** | `T404: 0`, `T2: 300`, `sponsor_residual_wei: 200`, `slashed_bonds_wei: 50` | [`0x52367354…`](https://explorer-studio.genlayer.com/transactions/0x52367354e2dd4f8c708d0f5c9a95530aaad391e905b42700a27e12453d27a9d8) |
| **Live Native `withdraw()` (All 5 Payouts)** | `T2` (`650`), `T3` (`450`), `Sponsor` (`100`), `wf-2 T2` (`350`), `wf-2 Sponsor` (`250`) $\to$ **Native balance `0 wei`, `active_waterfall_count: 0`** | [`0x8fc052bc…`](https://explorer-studio.genlayer.com/transactions/0x8fc052bc46ac7d14aad2798c303693d3d3b0bb75d5614cfb8beb737dbcd0184f), [`0xae3b9cbd…`](https://explorer-studio.genlayer.com/transactions/0xae3b9cbdb12ecd23731bf0eb3718bfc17ba38f8a7516792234e0b7ffd393e1a0) |
| **URL, Freeze & Expiry Abuse Guards** | `/main/`, `%2e%2e`, early outsider freeze, replay `T1`, slashed/double withdraw, premature `expire_waterfall` | [`0xceac7b3a…`](https://explorer-studio.genlayer.com/transactions/0xceac7b3aeb4012ee5da5e0493eb86208297eba69942880b90f9946908321bf42), [`0x5e58870b…`](https://explorer-studio.genlayer.com/transactions/0x5e58870b76eeea97e2b7a9654d94113c745ac07361ac6c6997ca73f940be8ef7), [`0x65bed82f…`](https://explorer-studio.genlayer.com/transactions/0x65bed82fd42eda8a9ff54409ac892d4c2821882ca28f1244aa22335a1b10318e) |

---

## Local Verification

```bash
genvm-lint check contracts/tranche.py
genvm-lint typecheck contracts/tranche.py
pytest tests/direct -v
```
