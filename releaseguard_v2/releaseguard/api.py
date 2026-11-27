import os,secrets,json
from datetime import datetime,timedelta
from fastapi import FastAPI,Depends,HTTPException,Header
from fastapi.staticfiles import StaticFiles
from pydantic import Field
from .engine import Strict,Release,canonical,fingerprint,utcnow,Context,fresh
from .service import evaluate,config
from .intel import load
from .store import db,audit,get
from pathlib import Path
app=FastAPI(title='ReleaseGuard',version='1.0.0')

def auth(authorization: str=Header(default='')):
    token=authorization.removeprefix('Bearer ')
    configured=[os.getenv('RG_'+r.upper()+'_KEY','') for r in ('ci','reviewer','reader')]
    nonempty=[k for k in configured if k]
    if len(set(nonempty))!=len(nonempty): raise HTTPException(503,'Role keys must be distinct')
    for role in ('ci','reviewer','reader'):
        key=os.getenv('RG_'+role.upper()+'_KEY','')
        if key and authorization.startswith('Bearer ') and secrets.compare_digest(token,key): return role
    raise HTTPException(401,'Valid bearer token required')
def require(*roles):
    def check(role=Depends(auth)):
        if role not in roles: raise HTTPException(403,'Role not permitted')
        return role
    return check
class Approval(Strict):
    justification: str=Field(min_length=15,max_length=1000)
    minutes: int=Field(default=15,ge=1,le=60)
class Verify(Strict):
    digest: str=Field(pattern=r'^sha256:[a-f0-9]{64}$')
    service: str
    environment: str
    run_id: str
    commit: str
@app.get('/api/health')
def health(): return {'status':'ok'}
@app.post('/api/assessments',status_code=201)
def assessment(release:Release,role=Depends(require('ci'))):
    result=evaluate(release)
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        c.execute('INSERT INTO decisions VALUES(?,?)',(result['id'],canonical(result)))
        audit(c,'ASSESS',role,{'id':result['id'],'status':result['status'],'hash':fingerprint(result)})
        if result['status']!='ALLOW':
            c.execute('INSERT INTO outbox(decision_id,payload) VALUES(?,?)',(result['id'],canonical({'decision_id':result['id'],'service':release.service,'environment':release.environment,'status':result['status'],'risk':result['risk'],'reasons':result['reasons'],'owner':result['context']['owner']})))
    return result
@app.get('/api/assessments')
def history(role=Depends(auth)):
    with db() as c: return [json.loads(r['payload']) for r in c.execute('SELECT payload FROM decisions ORDER BY rowid DESC LIMIT 200')]
@app.get('/api/assessments/{id}')
def detail(id:str,role=Depends(auth)):
    with db() as c:
        d=get(c,id)
        if not d: raise HTTPException(404,'Decision not found')
        a=c.execute('SELECT payload FROM approvals WHERE decision_id=?',(id,)).fetchone()
        return {**d,'approval':json.loads(a['payload']) if a else None}
@app.post('/api/assessments/{id}/approve')
def approve(id:str,body:Approval,role=Depends(require('reviewer'))):
    with db() as c:
        c.execute('BEGIN IMMEDIATE'); d=get(c,id)
        if not d: raise HTTPException(404,'Decision not found')
        if not d['overridable'] or utcnow()>=datetime.fromisoformat(d['expires_at']): raise HTTPException(409,'Not eligible for approval')
        expiry=min(utcnow()+timedelta(minutes=body.minutes),datetime.fromisoformat(d['expires_at']))
        a={'decision_id':id,'actor':role,'justification':body.justification,'expires_at':expiry.isoformat()}
        try: c.execute('INSERT INTO approvals VALUES(?,?)',(id,canonical(a)))
        except __import__('sqlite3').IntegrityError: raise HTTPException(409,'Approval already exists')
        audit(c,'APPROVE',role,a)
    return a
@app.post('/api/assessments/{id}/verify')
def verify(id:str,body:Verify,role=Depends(require('ci'))):
    with db() as c:
        c.execute('BEGIN IMMEDIATE'); d=get(c,id)
        if not d: raise HTTPException(404,'Decision not found')
        p,contexts=config(); current=contexts.get(body.service,{}).get(body.environment)
        same=all(d['release'].get(k)==v for k,v in body.model_dump().items())
        current_ctx=Context.model_validate(current).model_dump() if current else None
        intel=load()
        unchanged=d['policy_hash']==fingerprint(p.model_dump()) and d['context_hash']==fingerprint(current_ctx) and d['intel_hash']==fingerprint(intel)
        needs_intel=any(f['kind']=='vulnerability' for f in d['findings'])
        intel_valid=not needs_intel or (intel.get('fetched_at') and fresh(intel['fetched_at'],utcnow(),p.max_feed_age_hours) and fresh(intel.get('source_as_of') or intel['fetched_at'],utcnow(),p.max_feed_age_hours) and (intel.get('mode')!='demo' or os.getenv('RG_DEMO')=='1'))
        mode_valid=d['release'].get('evidence_mode','live')!='synthetic' or os.getenv('RG_DEMO')=='1'
        valid= same and unchanged and intel_valid and mode_valid and utcnow()<datetime.fromisoformat(d['expires_at']) and all(utcnow()<datetime.fromisoformat(e['scanned_at'])+timedelta(hours=p.max_scan_age_hours) for e in d['evidence'] if e['status']=='success')
        a=c.execute('SELECT payload FROM approvals WHERE decision_id=?',(id,)).fetchone()
        allowed=bool(valid and (d['status']=='ALLOW' or (d['overridable'] and a and utcnow()<datetime.fromisoformat(json.loads(a['payload'])['expires_at']))))
        audit(c,'VERIFY',role,{'id':id,'allowed':allowed})
    return {'allowed':allowed,'status':d['status'],'decision_id':id}
@app.get('/api/audit')
def events(role=Depends(auth)):
    with db() as c:
        rows=c.execute('SELECT * FROM audit ORDER BY seq').fetchall(); prev='0'*64; valid=True; result=[]
        for row in rows:
            payload=json.loads(row['payload']); valid &= payload['previous']==prev and fingerprint(payload)==row['hash']; prev=row['hash']; result.append({'seq':row['seq'],**payload,'hash':prev})
    return {'valid':bool(valid),'events':result[-200:][::-1]}
@app.get('/api/alerts')
def alerts(role=Depends(auth)):
    with db() as c: return [dict(id=r['id'],delivered=bool(r['delivered']),**json.loads(r['payload'])) for r in c.execute('SELECT * FROM outbox ORDER BY id DESC LIMIT 200')]
app.mount('/',StaticFiles(directory=Path(__file__).parent/'static',html=True),name='dashboard')
