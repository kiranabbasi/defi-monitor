"""Read-only historical collection with isolated chronological windows and resumable checkpoints."""
import argparse, hashlib, json, os, re, sqlite3
from pathlib import Path
from exploitmon.config import normalise
from exploitmon.store import Store

BASE = Path(__file__).resolve().parent

def merge(target, source):
    for table, keys in [('blocks','number'),('samples','block,protocol,tx'),('alerts','block,protocol,tx')]:
        columns=[r[1] for r in source.execute(f'PRAGMA table_info({table})')]
        indices=[columns.index(k) for k in keys.split(',')]
        for row in source.execute(f'SELECT * FROM {table}'):
            vals=[row[i] for i in indices]
            if not target.execute(f'SELECT 1 FROM {table} WHERE '+ ' AND '.join(k+'=?' for k in keys.split(',')), vals).fetchone():
                target.execute(f'INSERT INTO {table} VALUES ('+','.join('?' for _ in row)+')',row)
    # flows/privileged are not merged: they are used only inside isolated replay windows.
    target.commit()

def main():
    p=argparse.ArgumentParser(); p.add_argument('--manifest',default=str(BASE/'datasets/benchmark_cases.json')); p.add_argument('--db',default='benchmark.db'); p.add_argument('--before',type=int,default=5); p.add_argument('--after',type=int,default=2); p.add_argument('--limit',type=int,default=3); p.add_argument('--seed-only',action='store_true'); a=p.parse_args()
    if min(a.before,a.after)<0 or a.limit<1: p.error('invalid window or limit')
    cases=json.loads(Path(a.manifest).read_text(encoding='utf-8-sig'))
    for c in cases:
        if c['label'] not in ('attack','normal') or not re.fullmatch(r'0x[0-9a-fA-F]{64}',c['tx']) or not c.get('source'): p.error('invalid case label/hash/source')
    if len({c['tx'].lower() for c in cases})!=len(cases): p.error('duplicate transactions')
    dest=Path(a.db); target=Store(str(dest)); old=target.q("SELECT value FROM meta WHERE key='mode'")
    if old and json.loads(old[0][0])!='historical_benchmark': target.close(); p.error('use a dedicated benchmark database')
    target.set_meta('mode','historical_benchmark'); target.set_meta('alert_score',50); target.set_meta('network',{'chain_id':1,'name':'Ethereum Mainnet'})
    existing=target.q("SELECT value FROM meta WHERE key='evaluation_labels'"); labels={x['tx']:x for x in json.loads(existing[0][0])} if existing else {}
    existing=target.q("SELECT value FROM meta WHERE key='protocols'"); protocols=json.loads(existing[0][0]) if existing else {}
    seed=BASE/'historical_attacks.db'
    if seed.exists():
        with sqlite3.connect(seed.resolve().as_uri()+'?mode=ro',uri=True) as src:
            merge(target.db,src)
        c=cases[0] if cases and cases[0]['tx'].lower()=='0xb676d789bb8b66a08105c844a49c2bcffb400e5c1cfabd4bc30cca4bff3c9801' else None
        if c:
            labels[c['tx']]=dict(c); protocols[c['name']]={'addresses':c['addresses'],'tokens':c['tokens']}
    def persist():
        target.set_meta('protocols',protocols); target.set_meta('evaluation_labels',list(labels.values()))
    persist()
    if not a.seed_only:
        from exploitmon.rpc import Rpc
        from exploitmon.monitor import Monitor
        url=os.environ.get('RPC_URL');
        if not url: raise SystemExit('Set RPC_URL before collecting')
        rpc=Rpc(url)
        if rpc.chain_id()!=1: raise SystemExit('Ethereum mainnet required')
        cache=dest.parent/(dest.stem+'_windows'); cache.mkdir(exist_ok=True)
        for c in cases[:a.limit]:
            if c['tx'] in labels: print('Already collected:',c['name']); continue
            try:
                tx=rpc.call('eth_getTransactionByHash',c['tx']); number=int(tx['blockNumber'],16)
                raw={'network':'Ethereum Mainnet','protocols':{c['name']:{'addresses':c['addresses'],'tokens':c['tokens']}},'weth':'0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2','price_sources':c.get('price_sources',[]),'thresholds':{'alert_score':50}}
                cfg=normalise(raw); start=max(0,number-a.before); end=number+a.after
                key=hashlib.sha256(json.dumps([c,start,end],sort_keys=True).encode()).hexdigest()[:24]
                s=Store(str(cache/(key+'.db')))
                try:
                    Monitor(rpc,cfg,s,live_pause=False,send=lambda _:True).replay(start,end)
                    merge(target.db,s.db)
                finally: s.close()
                labels[c['tx']]=dict(c); protocols[c['name']]=raw['protocols'][c['name']]; persist(); print('Collected:',c['name'],flush=True)
            except Exception as e:
                print('Collection failed:',c['name'],type(e).__name__,flush=True)
    print({t:target.q('SELECT COUNT(*) FROM '+t)[0][0] for t in ('blocks','samples','alerts')}); target.close()
if __name__=='__main__': main()
