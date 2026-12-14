import copy
import pytest
from exploitmon import config, evaluate, notify, rules, synthetic as syn
from exploitmon.anomaly import AnomalyModel
from exploitmon.detector import detect
from exploitmon.features import extract
from exploitmon.monitor import Monitor
from exploitmon.store import Store
from exploitmon.trace import parse

CFG = syn.config()
CASES = {c["name"]: c for c in syn.cases()}

def run(name, cfg=CFG, **kw):
    c = CASES[name]
    return detect(c["tx"], c["trace"], cfg, c["balances"], c["recent"], **kw)[0]

def ids(r): return {x["id"] for x in r["rules"]}

@pytest.mark.parametrize("name,rule", [
    ("reentrant-shape", "R2_REENTRANT_DRAIN"), ("price-shape", "R1_PRICE_MANIPULATION"),
    ("upgrade-then-drain", "R3_OUTFLOW_AFTER_CHANGE"), ("flash-logic-drain", "R4_LARGE_OUTFLOW")])
def test_attack_shapes_alert(name, rule):
    r = run(name)
    assert rule in ids(r) and r["score"] >= 70

@pytest.mark.parametrize("name", ["small-withdrawal", "flash-arbitrage", "deposit", "slow-drain"])
def test_quiet_cases(name):
    assert run(name)["score"] < 50

def test_known_false_positive_and_allowlist():
    assert run("whale-exit")["score"] >= 50          # honest limit of balance rules
    cfg = copy.deepcopy(CFG); cfg["allow_senders"] = {syn.USER}
    assert run("whale-exit", cfg)["score"] <= 40

def test_reverted_frames_are_ignored():
    root = copy.deepcopy(CASES["flash-logic-drain"]["trace"]); root["error"] = "execution reverted"
    assert not parse(root).logs

def test_delegatecall_and_static_calls_are_not_reentrancy():
    root = syn.frame(syn.USER, syn.VAULT, calls=[
        syn.frame(syn.VAULT, syn.HELPER, kind="DELEGATECALL"),
        syn.frame(syn.VAULT, syn.POOL, calls=[syn.frame(syn.POOL, syn.VAULT, kind="STATICCALL")])])
    f = extract(parse(root), CFG["protocols"]["DemoVault"], CFG, {})
    assert f["reentry"] == 1

def test_untracked_token_events_are_ignored():
    log = syn.transfer(syn.VAULT, syn.USER, 900); log["address"] = syn.A(0x99)
    f = extract(parse(syn.frame(syn.USER, syn.VAULT, logs=[log])), CFG["protocols"]["DemoVault"], CFG,
                syn.BALANCES["DemoVault"])
    assert f["loss_fraction"] == 0

def test_log_and_call_order():
    log = syn.transfer(syn.VAULT, syn.USER, 1); log["position"] = "0x0"
    t = parse(syn.frame(syn.USER, syn.VAULT, calls=[syn.frame(syn.VAULT, syn.POOL)], logs=[log]))
    assert t.logs[0].order < t.calls[1].order

def test_model_alone_never_pages_or_pauses():
    assert rules.combine([], True) < 50

def test_model_needs_enough_data_then_flags_outlier():
    try:
        import sklearn.ensemble  # noqa: F401
    except Exception:
        pytest.skip("scikit-learn unavailable")
    normal = [run("small-withdrawal")["features"]] * 250
    m = AnomalyModel()
    assert m.fit({"DemoVault": normal[:10]}) == []
    assert m.fit({"DemoVault": normal}) == ["DemoVault"]

def test_pause_is_dry_run_by_default(monkeypatch):
    monkeypatch.setenv("PAUSE_WEBHOOK_URL", "http://example.invalid")
    called = []
    assert notify.pause(run("flash-logic-drain"), live=False, post=lambda *a, **k: called.append(1)) == "dry run"
    assert not called

def test_html_report_escapes_and_lists_rules(tmp_path):
    from exploitmon import report
    store = Store(str(tmp_path / "r.db"))
    r = run("reentrant-shape")
    r["protocol"] = "<script>x</script>"
    store.save_result(r, 0.5); store.save_block(100, "h", 0)
    page = report.build(str(tmp_path / "r.db"))
    assert "R2_REENTRANT_DRAIN" in page and "<script>x" not in page and "&lt;script&gt;" in page

def test_bad_config_rejected():
    with pytest.raises(ValueError):
        config.normalise({"protocols": {"x": {"addresses": ["0x12"], "tokens": []}}})

def test_rolling_window_catches_slow_drain_once(tmp_path):
    store, sent = Store(str(tmp_path / "s.db")), []
    class Slow(FakeRpc):
        def balances(self, p, n):
            taken = sum(1 for b in self.roots if b <= n) * 50
            return {syn.TOKEN: (1000 - taken) * syn.E18}
        def block(self, n):
            b = super().block(n)
            for tx in b["transactions"]:
                b["transactions"] = [{**tx, "hash": f"0x{n:064x}"}]
            return b
    rpc = Slow()
    for n in range(1, 8):
        rpc.roots[n] = syn.withdraw(50)          # 5% each: under the single-transaction limit
    mon = Monitor(rpc, CFG, store, send=sent.append)
    for n in range(1, 8):
        assert mon.process(n)
    assert len(sent) == 1 and "R5_ROLLING_OUTFLOW" in sent[0]

class FakeRpc:
    def __init__(self): self.fork = "a"; self.roots = {}
    def block(self, n):
        tx = [CASES["flash-logic-drain"]["tx"]] if n in self.roots else []
        return {"hash": f"{self.fork}{n}", "parentHash": f"{self.fork}{n-1}", "timestamp": "0x0", "transactions": tx}
    def block_traces(self, b): return [self.roots[int(b["hash"][1:])]] if b["transactions"] else []
    def balances(self, p, n): return dict(syn.BALANCES["DemoVault"])

def test_monitor_alerts_and_handles_reorg(tmp_path):
    rpc, sent, store = FakeRpc(), [], Store(str(tmp_path / "t.db"))
    rpc.roots[2] = CASES["flash-logic-drain"]["trace"]
    mon = Monitor(rpc, CFG, store, send=sent.append)
    assert mon.process(1) and mon.process(2)
    assert len(sent) == 1
    rpc.fork = "b"
    assert mon.process(3) is False                      # parent hash changed
    assert store.q("SELECT status FROM alerts") == [("reorged",)]

def test_evaluation(tmp_path):
    import json
    for c in syn.cases():
        (tmp_path / f"{c['name']}.json").write_text(json.dumps(c))
    r = evaluate.evaluate(str(tmp_path), CFG)
    assert (r["tp"], r["fn"], r["fp"], r["tn"]) == (4, 1, 1, 3)
