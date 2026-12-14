import copy, json, pytest
from exploitmon import config, insight, synthetic as syn
from exploitmon.detector import detect
from exploitmon.monitor import Monitor, summarise_replay
from exploitmon.store import Store
from exploitmon.ui.data import Repo
from test_monitor import CASES, CFG, FakeRpc

def seeded(tmp_path, names=("flash-logic-drain", "reentrant-shape")):
    path = str(tmp_path / "p.db")
    store = Store(path)
    for n in names:
        c = CASES[n]
        store.save_result(detect(c["tx"], c["trace"], CFG, c["balances"], c["recent"], block=c["block"])[0], 0.0)
    store.save_block(100, "h", 0)
    return path, store

def test_status_survives_reprocessing_but_reorged_revives(tmp_path):
    path, store = seeded(tmp_path, ("flash-logic-drain",))
    tx, block = store.q("SELECT tx,block FROM alerts")[0]
    store.set_status(tx, "DemoVault", block, "false_positive")
    c = CASES["flash-logic-drain"]
    store.save_result(detect(c["tx"], c["trace"], CFG, c["balances"], block=c["block"])[0], 1.0)
    store.db.commit()
    assert store.q("SELECT status FROM alerts") == [("false_positive",)]
    store.set_status(tx, "DemoVault", block, "reorged")
    store.save_result(detect(c["tx"], c["trace"], CFG, c["balances"], block=c["block"])[0], 1.0)
    assert store.q("SELECT status FROM alerts") == [("active",)]
    with pytest.raises(ValueError):
        store.set_status(tx, "DemoVault", block, "bogus")

def test_alert_is_not_sent_twice_after_reprocessing(tmp_path):
    rpc, sent, store = FakeRpc(), [], Store(str(tmp_path / "d.db"))
    rpc.roots[1] = CASES["flash-logic-drain"]["trace"]
    mon = Monitor(rpc, CFG, store, send=sent.append)
    assert mon.process(1)
    store.rollback_from(1)                     # e.g. state rewound, same transaction seen again
    assert mon.process(1)
    assert len(sent) == 1

def test_run_records_rpc_failure_and_recovery(tmp_path):
    from exploitmon.rpc import RpcError
    class Flaky(FakeRpc):
        calls = 0
        def head(self):
            Flaky.calls += 1
            if Flaky.calls == 1:
                raise RpcError("timeout")
            return 2
    store = Store(str(tmp_path / "f.db"))
    Monitor(Flaky(), CFG, store).run(start=1, poll=0, stop=lambda n: n > 2)
    kinds = [k for (k,) in store.q("SELECT kind FROM events")]
    assert {"start", "rpc_error", "recovered"} <= set(kinds)
    assert store.last_block() == 2

def test_replay_scores_against_labels_and_is_resumable(tmp_path):
    rpc, store = FakeRpc(), Store(str(tmp_path / "r.db"))
    rpc.roots[2] = CASES["flash-logic-drain"]["trace"]
    tx = CASES["flash-logic-drain"]["tx"]["hash"]
    mon = Monitor(rpc, CFG, store, send=lambda m: None)
    labels = [{"tx": tx, "label": "attack", "name": "drain"}, {"tx": "0x" + "ab" * 32, "label": "attack", "name": "absent"}]
    out = mon.replay(1, 3, labels)
    assert [x["verdict"] for x in out["labelled"]] == ["detected", "not observed"]
    assert mon.replay(1, 3)["alerts_at_threshold"] == 1 and store.last_block() == 3

def test_protocol_threshold_override_changes_score():
    cfg = copy.deepcopy(CFG)
    cfg["protocols"]["DemoVault"]["thresholds"] = {"large_loss": 0.99}
    c = CASES["flash-logic-drain"]
    assert detect(c["tx"], c["trace"], cfg, c["balances"])[0]["score"] < detect(c["tx"], c["trace"], CFG, c["balances"])[0]["score"]
    with pytest.raises(ValueError):
        config.normalise({"protocols": {"x": {"addresses": [syn.VAULT], "tokens": [], "thresholds": {"nope": 1}}}})

def test_fund_flow_findings():
    a = detect(CASES["flash-logic-drain"]["tx"], CASES["flash-logic-drain"]["trace"], CFG, CASES["flash-logic-drain"]["balances"])[0]
    fl = insight.flows(a, [syn.VAULT])
    assert fl["recipients"] and fl["recipients"][0][3] == 1.0
    assert any("received" in f for f in fl["findings"])
    assert "flash" in insight.explain(a).lower() or "balance" in insight.explain(a)

def test_triage_precision_counts_only_reviewed():
    rows = [{"status": "confirmed", "rules": ["R1"]}, {"status": "false_positive", "rules": ["R1"]},
            {"status": "active", "rules": ["R1"]}]
    t = insight.triage(rows)
    assert t["precision"] == 0.5 and t["reviewed"] == 2 and t["by_rule"]["R1"]["alerts"] == 3

def test_dashboard_data_reads_real_rows_and_old_databases(tmp_path):
    path, store = seeded(tmp_path)
    repo = Repo(path)
    inc = repo.incidents()
    assert len(inc) == 2 and repo.incident(inc[0]["id"])["rules"]
    assert repo.health()["state"] == "no heartbeat" and repo.overview(inc)["open"]
    assert not Repo(str(tmp_path / "missing.db")).ready
    import sqlite3
    old = tmp_path / "old.db"                  # database from before this version: no meta/events tables
    con = sqlite3.connect(old)
    con.executescript("CREATE TABLE alerts(tx,protocol,block,score,severity,latency,status,body);"
                      "CREATE TABLE blocks(number,hash,ts,processed);")
    con.commit(); con.close()
    r = Repo(str(old)); assert r.ready and r.events() == [] and r.meta("network", {}) == {}
