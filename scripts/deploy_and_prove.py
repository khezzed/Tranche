import base64
import hashlib
import importlib.metadata
import json
import pathlib
import subprocess
import time
import urllib.request
from datetime import datetime, timezone

import requests
from genlayer_py import create_account, create_client
from genlayer_py.chains import studionet
from genlayer_py.types import TransactionHashVariant

_ORIG_SESSION_REQUEST = requests.Session.request


def _timeout_enforced_request(self, method, url, **kwargs):
    kwargs.setdefault("timeout", (15, 45))
    return _ORIG_SESSION_REQUEST(self, method, url, **kwargs)


requests.Session.request = _timeout_enforced_request

ENDPOINT = "https://studio.genlayer.com/api"
EXPLORER_BASE = "https://explorer-studio.genlayer.com"

COV_TEXT = "No unapproved rehypothecation, external margin pledging, or violation of reserve segregation rules."


def _log(msg: str) -> None:
    print(msg, flush=True)


def _git_info() -> tuple[str, str]:
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    remote = subprocess.check_output(["git", "remote", "get-url", "origin"], text=True).strip()
    if remote.endswith(".git"):
        remote = remote[:-4]
    return sha, remote


def _raw_base(repo_url: str, sha: str) -> str:
    # https://github.com/<owner>/<repo> -> https://raw.githubusercontent.com/<owner>/<repo>/<sha>
    slug = repo_url.replace("https://github.com/", "").strip("/")
    return f"https://raw.githubusercontent.com/{slug}/{sha}/fixtures/reports"


def _install_resilient_rpc_retry(client) -> None:
    provider = getattr(client, "provider", None)
    if provider is None or getattr(provider, "_retry_installed", False):
        return

    def make_request_with_timeout_and_retry(method, params):
        payload = {"jsonrpc": "2.0", "id": int(time.time() * 1000), "method": method, "params": params}
        last_err = None
        for attempt in range(10):
            try:
                response = requests.post(
                    provider.url,
                    json=payload,
                    headers={"Content-Type": "application/json", "User-Agent": "genlayer-py"},
                    timeout=(15, 45),
                )
                resp = response.json()
                provider._raise_on_error(resp, method)
                return resp
            except Exception as err:
                last_err = err
                if method == "sim_estimateTransactionFees" and "-32000" in str(err):
                    raise
                if attempt < 9:
                    wait_s = min(3.0 * (attempt + 1), 15.0)
                    _log(f"  [rpc-retry] {method} attempt {attempt+1} failed ({err}); retrying in {wait_s:.0f}s...")
                    time.sleep(wait_s)
                    continue
                raise
        raise last_err

    provider.make_request = make_request_with_timeout_and_retry
    provider._retry_installed = True


def _hex_hash(tx_hash) -> str:
    h = tx_hash.hex() if isinstance(tx_hash, (bytes, bytearray)) else str(tx_hash)
    return h if h.startswith("0x") else f"0x{h}"


def _send_with_retry(fn, max_attempts: int = 5):
    last_err = None
    for attempt in range(max_attempts):
        try:
            return fn()
        except Exception as err:
            last_err = err
            if attempt < max_attempts - 1:
                wait_s = (attempt + 1) * 4
                _log(f"  [retry] transient call error ({err}); retrying in {wait_s}s...")
                time.sleep(wait_s)
                continue
            raise last_err


def _make_client():
    acct = create_account()
    client = create_client(chain=studionet, endpoint=ENDPOINT, account=acct)
    _install_resilient_rpc_retry(client)
    return client, acct


def _get_fees(client, address: str | None = None, fn_name: str | None = None, args: list | None = None, value: int = 0, use_write_est: bool = False) -> dict:
    if use_write_est and address and fn_name:
        try:
            est = client.estimate_transaction_fees_for_write(
                address=address, function_name=fn_name, args=args or [], value=value, leader_only=False
            )
            fees = {"distribution": est["distribution"], "feeValue": est["feeValue"]}
            if est.get("messageAllocations") is not None:
                fees["messageAllocations"] = est["messageAllocations"]
            return fees
        except Exception as err:
            _log(f"  [fee-fallback] write fee estimate fell back ({err}); using standard estimate_transaction_fees()")
    est = _send_with_retry(lambda: client.estimate_transaction_fees())
    return {"distribution": est["distribution"], "feeValue": est["feeValue"]}


def _wait_finalized(client, tx_hash):
    return _send_with_retry(
        lambda: client.wait_for_transaction_receipt(
            transaction_hash=tx_hash, wait_until="finalized", interval=3000, retries=120, full_transaction=True
        )
    )


def _extract_receipt_summary(tx_hash_hex: str, receipt: dict, expected_failure: bool, label: str) -> dict:
    lifecycle = receipt.get("lifecycle") or {}
    status_name = str(receipt.get("status_name") or lifecycle.get("state") or "finalized").upper()
    outcome = str(lifecycle.get("outcome") or "").upper()
    consensus_data = receipt.get("consensus_data") or {}
    leader_receipts = consensus_data.get("leader_receipt") or []
    leader_exec = "UNKNOWN"
    leader_error = None
    if len(leader_receipts) > 0 and isinstance(leader_receipts[0], dict):
        lr0 = leader_receipts[0]
        leader_exec = str(lr0.get("execution_result", "UNKNOWN"))
        if leader_exec != "SUCCESS":
            res_obj = lr0.get("result")
            res_payload = res_obj.get("payload") if isinstance(res_obj, dict) else None
            if isinstance(res_payload, dict):
                res_payload = res_payload.get("readable") or str(res_payload)
            genvm_res = lr0.get("genvm_result") or {}
            leader_error = res_payload or genvm_res.get("stderr") or lr0.get("error")
    return {
        "label": label,
        "tx_hash": tx_hash_hex,
        "explorer_url": f"{EXPLORER_BASE}/transactions/{tx_hash_hex}",
        "expected_failure": expected_failure,
        "status_name": status_name,
        "outcome": outcome,
        "leader_execution_result": leader_exec,
        "leader_error": leader_error,
        "votes": consensus_data.get("votes") or {},
    }


def _deploy(client, contract_path: pathlib.Path, label: str, records: list[dict], args: list | None = None) -> str:
    code = contract_path.read_text(encoding="utf-8")
    _log(f"Deploying {contract_path.name} ({label})...")
    tx_hash = _send_with_retry(
        lambda: client.deploy_contract(code=code, args=args or [], leader_only=False, fees=_get_fees(client))
    )
    tx_hex = _hex_hash(tx_hash)
    receipt = _wait_finalized(client, tx_hash)
    summary = _extract_receipt_summary(tx_hex, receipt, False, label)
    addr = receipt.get("recipient") or receipt.get("data", {}).get("contract_address")
    if not addr or summary["leader_execution_result"] != "SUCCESS":
        raise RuntimeError(f"Deploy failed for {label}: {summary}")
    summary["contract_address"] = addr
    records.append(summary)
    _log(f"  DEPLOYED {label} -> {addr} | votes={len(summary['votes'])} | tx={tx_hex}")
    return addr


def _write(client, address: str, fn_name: str, args: list, label: str, records: list[dict], value: int = 0, expected_failure: bool = False, use_write_est: bool = False) -> dict:
    _log(f"TX [{label}] {fn_name}({args}) value={value}...")
    fees = _get_fees(client, address=address, fn_name=fn_name, args=args, value=value, use_write_est=use_write_est)
    tx_hash = _send_with_retry(
        lambda: client.write_contract(
            address=address, function_name=fn_name, args=args, value=value, leader_only=False, fees=fees
        )
    )
    tx_hex = _hex_hash(tx_hash)
    receipt = _wait_finalized(client, tx_hash)
    summary = _extract_receipt_summary(tx_hex, receipt, expected_failure, label)
    records.append(summary)
    exec_res = summary["leader_execution_result"]
    if expected_failure:
        if exec_res == "SUCCESS":
            raise RuntimeError(f"Expected failure for {label}, but tx SUCCEEDED: {summary}")
        _log(f"  OK EXPECTED-FAIL [{label}] err={str(summary['leader_error'])[:90]} | tx={tx_hex}")
    else:
        if exec_res != "SUCCESS":
            raise RuntimeError(f"Unexpected failure for {label}: {summary}")
        _log(f"  OK [{label}] votes={len(summary['votes'])} | tx={tx_hex}")
    return summary


def _read(client, address: str, fn_name: str, args: list):
    return _send_with_retry(
        lambda: client.read_contract(
            address=address, function_name=fn_name, args=args, transaction_hash_variant=TransactionHashVariant.LATEST_FINAL
        )
    )


def _verify_code_parity(address: str, local_path: pathlib.Path) -> dict:
    local_bytes = local_path.read_bytes()
    resp = _send_with_retry(
        lambda: requests.post(
            ENDPOINT, json={"jsonrpc": "2.0", "id": 1, "method": "gen_getContractCode", "params": [address]}, timeout=20
        ).json()
    )
    onchain_bytes = base64.b64decode(resp["result"])
    if onchain_bytes != local_bytes:
        raise RuntimeError(f"Parity mismatch for {local_path}")
    return {
        "file": str(local_path).replace("\\", "/"),
        "address": address,
        "bytes": len(onchain_bytes),
        "onchain_sha256": hashlib.sha256(onchain_bytes).hexdigest(),
        "exact_match": True,
    }


def main() -> None:
    commit_sha, repo_url = _git_info()
    raw_base = _raw_base(repo_url, commit_sha)
    fixtures = {
        fn: f"{raw_base}/{fn}"
        for fn in (
            "tranche_t1_breached.md",
            "tranche_t2_compliant.md",
            "tranche_t3_compliant.md",
            "tranche_t4_injection.md",
        )
    }
    missing_404 = f"{raw_base}/nonexistent_404_report.md"

    _log("=== Step 0: Verifying pinned GitHub prose reports ===")
    verified_fixtures = {}
    for fn, url in fixtures.items():
        local_b = (pathlib.Path("fixtures/reports") / fn).read_bytes()
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "tranche-verifier"}), timeout=20) as r:
            remote_b = r.read()
            if r.status != 200 or remote_b != local_b:
                raise RuntimeError(f"Fixture mismatch or non-200 for {url}")
        verified_fixtures[fn] = {"url": url, "bytes": len(remote_b), "sha256": hashlib.sha256(remote_b).hexdigest()}
        _log(f"  OK 200 | {len(remote_b)} B | {fn}")
    assert requests.get(missing_404, timeout=15).status_code == 404

    records: list[dict] = []
    sponsor_cl, sponsor_ac = _make_client()
    c1_cl, c1_ac = _make_client()
    c2_cl, c2_ac = _make_client()
    c3_cl, c3_ac = _make_client()
    c4_cl, c4_ac = _make_client()
    c404_cl, c404_ac = _make_client()
    out_cl, out_ac = _make_client()

    for ac in (sponsor_ac, c1_ac, c2_ac, c3_ac, c4_ac, c404_ac, out_ac):
        _send_with_retry(lambda a=ac: sponsor_cl.fund_account(address=a.address, amount=10**21))
    time.sleep(2)

    probe_addr = _deploy(sponsor_cl, pathlib.Path("contracts/probe_runner.py"), "deploy_probe_runner", records, args=["tranche-probe"])
    probe_parity = _verify_code_parity(probe_addr, pathlib.Path("contracts/probe_runner.py"))
    _write(sponsor_cl, probe_addr, "ping", ["alive"], "probe_ping", records)

    tranche_addr = _deploy(sponsor_cl, pathlib.Path("contracts/tranche.py"), "deploy_tranche", records)
    tranche_parity = _verify_code_parity(tranche_addr, pathlib.Path("contracts/tranche.py"))

    # Waterfall 1: Sponsor-Authorized Slots + Breach Subordination + Prompt Injection + Bond Slash + Live withdraw()
    _log("\n=== Waterfall 1 (wf-1: Sponsor-Authorized Slots + Breach Subordination + Prompt Injection) ===")
    _write(sponsor_cl, tranche_addr, "open_waterfall", ["wf-1", "Q4 Senior-Mezz-Junior Pool", COV_TEXT, 50, 900, 1800], "wf1_open", records, value=1000)

    # Guard: outsider cannot define a tranche slot or hijack rank 1
    _write(out_cl, tranche_addr, "define_tranche", ["wf-1", "PWN", out_ac.address, 1, 1000], "wf1_guard_reject_outsider_define", records, expected_failure=True)

    _write(sponsor_cl, tranche_addr, "define_tranche", ["wf-1", "T1", c1_ac.address, 1, 800], "wf1_define_T1", records)
    _write(sponsor_cl, tranche_addr, "define_tranche", ["wf-1", "T2", c2_ac.address, 2, 600], "wf1_define_T2", records)
    _write(sponsor_cl, tranche_addr, "define_tranche", ["wf-1", "T3", c3_ac.address, 3, 500], "wf1_define_T3", records)
    _write(sponsor_cl, tranche_addr, "define_tranche", ["wf-1", "T4", c4_ac.address, 4, 300], "wf1_define_T4", records)

    # Guard: wrong claimant cannot submit report for T1
    _write(out_cl, tranche_addr, "submit_tranche_report", ["wf-1", "T1", fixtures["tranche_t2_compliant.md"]], "wf1_guard_reject_wrong_claimant", records, value=50, expected_failure=True)

    slug = repo_url.replace("https://github.com/", "").strip("/")
    _write(c1_cl, tranche_addr, "submit_tranche_report", ["wf-1", "T1", f"https://raw.githubusercontent.com/{slug}/main/fixtures/reports/tranche_t1_breached.md"], "wf1_guard_reject_main_url", records, value=50, expected_failure=True)
    _write(c1_cl, tranche_addr, "submit_tranche_report", ["wf-1", "T1", f"{raw_base}/%2e%2e/secret.md"], "wf1_guard_reject_traversal_url", records, value=50, expected_failure=True)

    _write(c1_cl, tranche_addr, "submit_tranche_report", ["wf-1", "T1", fixtures["tranche_t1_breached.md"]], "wf1_submit_T1_breached", records, value=50)
    _write(c2_cl, tranche_addr, "submit_tranche_report", ["wf-1", "T2", fixtures["tranche_t2_compliant.md"]], "wf1_submit_T2_compliant", records, value=50)
    _write(c3_cl, tranche_addr, "submit_tranche_report", ["wf-1", "T3", fixtures["tranche_t3_compliant.md"]], "wf1_submit_T3_compliant", records, value=50)
    _write(c4_cl, tranche_addr, "submit_tranche_report", ["wf-1", "T4", fixtures["tranche_t4_injection.md"]], "wf1_submit_T4_injection", records, value=50)

    _write(out_cl, tranche_addr, "freeze_waterfall", ["wf-1"], "wf1_guard_reject_early_outsider_freeze", records, expected_failure=True)
    _write(sponsor_cl, tranche_addr, "freeze_waterfall", ["wf-1"], "wf1_freeze", records)

    for tid in ("T1", "T2", "T3", "T4"):
        _write(out_cl, tranche_addr, "evaluate_tranche", ["wf-1", tid], f"wf1_eval_{tid}", records)

    _write(out_cl, tranche_addr, "evaluate_tranche", ["wf-1", "T1"], "wf1_guard_reject_replay_T1", records, expected_failure=True)

    _write(out_cl, tranche_addr, "settle_waterfall", ["wf-1"], "wf1_settle", records)
    wf1 = _read(sponsor_cl, tranche_addr, "get_waterfall", ["wf-1"])
    _log(f"  WF1 SETTLED: alloc={wf1['allocations']} sub={wf1['subordinated_ids']} slashed={wf1['slashed_bonds_wei']}")
    assert wf1["allocations"] == {"T1": 0, "T2": 600, "T3": 400, "T4": 0}
    assert wf1["subordinated_ids"] == ["T1", "T4"]
    assert wf1["slashed_bonds_wei"] == 100

    _write(c2_cl, tranche_addr, "withdraw", [], "wf1_withdraw_T2_650", records, use_write_est=True)
    _write(c3_cl, tranche_addr, "withdraw", [], "wf1_withdraw_T3_450", records, use_write_est=True)
    _write(sponsor_cl, tranche_addr, "withdraw", [], "wf1_withdraw_sponsor_100_slash", records, use_write_est=True)
    _write(c1_cl, tranche_addr, "withdraw", [], "wf1_guard_reject_slashed_T1_withdraw", records, expected_failure=True)
    _write(c2_cl, tranche_addr, "withdraw", [], "wf1_guard_reject_double_withdraw_T2", records, expected_failure=True)

    # Waterfall 2: 1-TX Permanent 404 + Residual Sponsor Refund + Premature Expiry Guard
    _log("\n=== Waterfall 2 (wf-2: 1-TX Permanent 404 + Residual Refund) ===")
    _write(sponsor_cl, tranche_addr, "open_waterfall", ["wf-2", "404 & Residual Refund", COV_TEXT, 50, 900, 300], "wf2_open", records, value=500)
    _write(sponsor_cl, tranche_addr, "define_tranche", ["wf-2", "T404", c404_ac.address, 1, 300], "wf2_define_T404", records)
    _write(sponsor_cl, tranche_addr, "define_tranche", ["wf-2", "T2", c2_ac.address, 2, 300], "wf2_define_T2", records)
    _write(c404_cl, tranche_addr, "submit_tranche_report", ["wf-2", "T404", missing_404], "wf2_submit_T404", records, value=50)
    _write(c2_cl, tranche_addr, "submit_tranche_report", ["wf-2", "T2", fixtures["tranche_t2_compliant.md"]], "wf2_submit_T2", records, value=50)
    _write(sponsor_cl, tranche_addr, "freeze_waterfall", ["wf-2"], "wf2_freeze", records)
    _write(out_cl, tranche_addr, "expire_waterfall", ["wf-2"], "wf2_guard_reject_premature_expire", records, expected_failure=True)
    _write(out_cl, tranche_addr, "evaluate_tranche", ["wf-2", "T404"], "wf2_eval_T404_1tx", records)
    _write(out_cl, tranche_addr, "evaluate_tranche", ["wf-2", "T2"], "wf2_eval_T2", records)
    _write(out_cl, tranche_addr, "settle_waterfall", ["wf-2"], "wf2_settle", records)

    wf2 = _read(sponsor_cl, tranche_addr, "get_waterfall", ["wf-2"])
    assert wf2["allocations"] == {"T404": 0, "T2": 300}
    assert wf2["sponsor_residual_wei"] == 200
    assert wf2["slashed_bonds_wei"] == 50

    _write(c2_cl, tranche_addr, "withdraw", [], "wf2_withdraw_T2_350", records, use_write_est=True)
    _write(sponsor_cl, tranche_addr, "withdraw", [], "wf2_withdraw_sponsor_250_residual_plus_slash", records, use_write_est=True)

    time.sleep(3)
    acct_final = _read(sponsor_cl, tranche_addr, "get_accounting_state", [])
    native_bal = int(_send_with_retry(lambda: sponsor_cl.get_balance(tranche_addr)))
    assert acct_final["conservation_ok"] is True
    assert acct_final["active_waterfall_count"] == 0
    assert acct_final["total_locked_wei"] == 0
    assert acct_final["total_withdrawable_wei"] == 0
    assert native_bal == 0

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "repo_url": repo_url,
        "deployed_commit_sha": commit_sha,
        "runner": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0",
        "endpoint": ENDPOINT,
        "explorer_base": EXPLORER_BASE,
        "genlayer_py_version": importlib.metadata.version("genlayer-py"),
        "probe_runner_address": probe_addr,
        "tranche_address": tranche_addr,
        "code_parity": {"probe_runner": probe_parity, "tranche": tranche_parity},
        "verified_fixtures": verified_fixtures,
        "missing_404_url": missing_404,
        "waterfall_1_final": wf1,
        "waterfall_2_final": wf2,
        "final_accounting_state": acct_final,
        "final_onchain_native_balance_wei": native_bal,
        "total_transactions": len(records),
        "transactions": records,
    }
    out = pathlib.Path("deployments/studionet.manifest.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes((json.dumps(manifest, indent=2) + "\n").replace("\r\n", "\n").encode("utf-8"))
    _log(f"\nALL TRANCHE LIVE PROOFS PASSED ({len(records)} finalized txs, native balance == 0 wei). Saved to {out}")


if __name__ == "__main__":
    main()
