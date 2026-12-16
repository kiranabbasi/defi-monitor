import json, sqlite3
from exploitmon.db_evaluation import metrics, rule_coverage
class Repo:
    def __init__(self):
        self.db=sqlite3.connect(':memory:')
        self.db.executescript('CREATE TABLE alerts(tx,score,body,status); CREATE TABLE samples(tx);')
    def q(self,sql,*args): return self.db.execute(sql,args).fetchall()
def test_coverage():
    r=Repo(); body=json.dumps({'rules':[{'id':'R2_REENTRANT_DRAIN'}]})
    r.db.executemany('INSERT INTO alerts VALUES (?,?,?,?)',[('a',95,body,'active'),('a',90,body,'active'),('b',70,body,'active')]); r.db.executemany('INSERT INTO samples VALUES (?)',[('a',),('b',)])
    labels=[{'tx':'a','label':'attack'}]
    row=rule_coverage(r,labels,50)[1]
    assert row['Transactions']==2 and row['Attack-labelled']==1 and row['Unlabelled']==1
    assert metrics(r,labels,50)[0]==dict(tp=1,fp=0,fn=0,tn=0)
