from exploitmon.db_evaluation import metrics
from exploitmon.ui.data import Repo
from exploitmon.store import Store

def test_database_specific_metrics(tmp_path):
    p = tmp_path / "a.db"
    s = Store(str(p))
    s.db.execute("INSERT INTO samples VALUES (1,'P','attack','{}')")
    s.db.execute("INSERT INTO samples VALUES (1,'P','normal','{}')")
    s.db.execute("INSERT INTO alerts VALUES ('attack','P',1,85,'CRITICAL',0,'active','{}')")
    s.db.commit()
    s.close()
    repo = Repo(str(p))
    labels = [{"tx":"attack","label":"attack"},{"tx":"normal","label":"normal"},{"tx":"absent","label":"attack"}]
    counts, rows = metrics(repo, labels, 50)
    assert counts == dict(tp=1,fp=0,fn=0,tn=1)
    assert rows[-1][-1] == "Not observed"
    assert metrics(repo,labels,90)[0]["fn"] == 1
    repo.close()
    s = Store(str(tmp_path/"empty.db")); s.close()
    repo = Repo(str(tmp_path/"empty.db"))
    assert sum(metrics(repo,labels,50)[0].values()) == 0
    repo.close()
