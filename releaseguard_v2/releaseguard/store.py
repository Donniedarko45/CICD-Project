import sqlite3, os, json
from contextlib import contextmanager
from .engine import canonical, fingerprint, utcnow
@contextmanager
def db():
    path=os.environ.get('RG_DB','data/releaseguard.db')
    os.makedirs(os.path.dirname(os.path.abspath(path)),exist_ok=True)
    c=sqlite3.connect(path,timeout=10); c.row_factory=sqlite3.Row
    try:
        c.execute('PRAGMA journal_mode=WAL')
        c.execute('CREATE TABLE IF NOT EXISTS decisions (id TEXT PRIMARY KEY, payload TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS approvals (decision_id TEXT PRIMARY KEY, payload TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL, hash TEXT NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, decision_id TEXT, payload TEXT, delivered INTEGER DEFAULT 0)')
        yield c; c.commit()
    except: c.rollback(); raise
    finally: c.close()
def audit(c,event,actor,data):
    prev=c.execute('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
    payload={'event':event,'actor':actor,'data':data,'at':utcnow().isoformat(),'previous':prev['hash'] if prev else '0'*64}
    c.execute('INSERT INTO audit(payload,hash) VALUES(?,?)',(canonical(payload),fingerprint(payload)))
def get(c,id):
    row=c.execute('SELECT payload FROM decisions WHERE id=?',(id,)).fetchone()
    return json.loads(row['payload']) if row else None
