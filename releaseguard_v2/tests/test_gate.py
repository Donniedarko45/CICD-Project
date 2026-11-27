from datetime import timedelta
import json
import pytest
from fastapi.testclient import TestClient
from releaseguard.api import app
from releaseguard.engine import Release,utcnow
from releaseguard.service import evaluate
from scripts.demo import manifest,seed
@pytest.fixture
def client(tmp_path,monkeypatch):
    monkeypatch.setenv('RG_DB',str(tmp_path/'db.sqlite')); monkeypatch.setenv('RG_INTEL',str(tmp_path/'intel.json')); monkeypatch.setenv('RG_DEMO','1'); monkeypatch.setenv('RG_CI_KEY','ci-test'); monkeypatch.setenv('RG_REVIEWER_KEY','review-test'); monkeypatch.setenv('RG_READER_KEY','read-test'); seed(tmp_path/'intel.json'); return TestClient(app)
def headers(role='ci'): return {'Authorization':'Bearer '+role+'-test'}
def submit(c,m):
    r=c.post('/api/assessments',json=m,headers=headers()); assert r.status_code==201,r.text; return r.json()
def verify(c,d,m): return c.post('/api/assessments/'+d['id']+'/verify',json={k:m[k] for k in ('digest','service','environment','run_id','commit')},headers=headers()).json()['allowed']
@pytest.mark.parametrize('environment,expected,risk',[('development','ALLOW',38.5),('production','REVIEW',74)])
def test_same_cve_context(client,environment,expected,risk):
    d=submit(client,manifest(environment)); assert (d['status'],d['risk'])==(expected,risk)
@pytest.mark.parametrize('kwargs,reason',[({'secret':True},'CONFIRMED_SECRET'),({'integrity':'invalid'},'ARTIFACT_INTEGRITY_INVALID'),({'environment':'production','cve':'CVE-2099-10002'},'KEV_EXPOSED_PRODUCTION')])
def test_hard_blocks(client,kwargs,reason):
    m=manifest(**kwargs); d=submit(client,m); assert d['status']=='BLOCK' and reason in d['reasons']; assert not verify(client,d,m); assert client.post('/api/assessments/'+d['id']+'/approve',headers=headers('review'),json={'justification':'Not allowed to override'}).status_code==409
@pytest.mark.parametrize('mode',['missing','stale','malformed','unknown_integrity','unknown_threat','unknown_context'])
def test_incomplete(client,mode):
    m=manifest()
    if mode=='missing': m['scans'].pop()
    if mode=='stale': m['scans'][0]['scanned_at']=(utcnow()-timedelta(days=3)).isoformat()
    if mode=='malformed': m['scans'][0]['report']={}
    if mode=='unknown_integrity': m['integrity']='unknown'
    if mode=='unknown_threat': m=manifest(cve='CVE-2099-99999')
    if mode=='unknown_context': m['service']='not-registered'
    d=submit(client,m); assert d['status']!='ALLOW' and not d['overridable'] and not verify(client,d,m)
def test_mismatch(client):
    m=manifest(); m['scans'][0]['digest']='sha256:'+'b'*64; d=submit(client,m); assert 'ARTIFACT_DIGEST_MISMATCH' in d['reasons']
def test_allow_verify_binding(client):
    m=manifest(); d=submit(client,m); assert verify(client,d,m); m['run_id']='different'; assert not verify(client,d,m)
def test_approval(client):
    m=manifest('production'); d=submit(client,m); assert not verify(client,d,m); path='/api/assessments/'+d['id']+'/approve'; body={'justification':'Security team reviewed mitigation.'}; assert client.post(path,headers=headers(),json=body).status_code==403; assert client.post(path,headers=headers('review'),json=body).status_code==200; assert verify(client,d,m); assert client.post(path,headers=headers('review'),json=body).status_code==409

def test_audit_alerts_redaction(client):
    d=submit(client,manifest(secret=True)); assert 'REDACTED-SYNTHETIC' not in json.dumps(d); a=client.get('/api/audit',headers=headers()).json(); assert a['valid'] and a['events']; assert len(client.get('/api/alerts',headers=headers()).json())==1

def test_auth(client):
    assert client.get('/api/assessments').status_code==401; assert client.post('/api/assessments',headers=headers('read'),json=manifest()).status_code==403

def test_demo_disabled(client,monkeypatch):
    monkeypatch.setenv('RG_DEMO','0'); d=submit(client,manifest()); assert d['status']=='BLOCK' and 'SYNTHETIC_EVIDENCE_NOT_PERMITTED' in d['reasons']
def test_dedup(client):
    m=manifest(); m['scans'].append(m['scans'][0]); d=submit(client,m); assert len(d['findings'])==1

def test_repeatability(client):
    m=Release.model_validate(manifest()); a=evaluate(m); b=evaluate(m); assert all(a[k]==b[k] for k in ['status','risk','reasons','findings','policy_hash','context_hash','intel_hash'])
def test_changed_feed_invalidates(client,monkeypatch):
    m=manifest(); d=submit(client,m); seed(__import__('os').environ['RG_INTEL']); assert not verify(client,d,m)
def test_ui(client):
    assert client.get('/').status_code==200 and 'ReleaseGuard' in client.get('/').text; assert client.get('/app.js').status_code==200

def test_demo_clean_evidence_never_allowed_when_disabled(client,monkeypatch):
    m=manifest(); m['scans'][0]['report']['Results'][0]['Vulnerabilities']=[]
    d=submit(client,m); assert d['status']=='ALLOW'; monkeypatch.setenv('RG_DEMO','0'); assert not verify(client,d,m)
    d=submit(client,m); assert d['status']=='BLOCK' and 'SYNTHETIC_EVIDENCE_NOT_PERMITTED' in d['reasons']

def test_duplicate_role_keys_fail_closed(client,monkeypatch):
    monkeypatch.setenv('RG_REVIEWER_KEY','ci-test'); assert client.get('/api/assessments',headers=headers()).status_code==503

@pytest.mark.parametrize('tool,report',[('trivy',{'Results':[]}),('trivy',{'Results':[{'Target':'image','Vulnerabilities':{}}]}),('trivy',{'Results':[{'Vulnerabilities':[]}]}),('semgrep',{'results':[],'errors':['scan failed']})])
def test_invalid_report_cannot_pass(client,tool,report):
    m=manifest(); next(s for s in m['scans'] if s['tool']==tool)['report']=report
    d=submit(client,m); assert d['status']!='ALLOW' and not d['overridable']

def live_clean():
    m=manifest(); m['evidence_mode']='live'; m['scans'][0]['report']={'Results':[{'Class':'os-pkgs','Target':'image','Vulnerabilities':[]}]}; m['scans'][1]['report']['paths']={'scanned':['demo_service/__main__.py']}; return m

def test_live_clean(client,monkeypatch):
    monkeypatch.setenv('RG_DEMO','0'); m=live_clean(); d=submit(client,m); assert d['status']=='ALLOW' and verify(client,d,m)

@pytest.mark.parametrize('tool',['trivy','semgrep'])
def test_live_requires_coverage(client,tool):
    m=live_clean(); report=next(s for s in m['scans'] if s['tool']==tool)['report']; report['Results'][0].pop('Class') if tool=='trivy' else report.pop('paths')
    d=submit(client,m); assert d['status']!='ALLOW' and not d['overridable']

def test_expired_approval(client):
    from releaseguard.store import db
    m=manifest('production'); d=submit(client,m); path='/api/assessments/'+d['id']+'/approve'; assert client.post(path,headers=headers('review'),json={'justification':'Reviewed synthetic evaluation case'}).status_code==200
    with db() as c:
        a=json.loads(c.execute('SELECT payload FROM approvals WHERE decision_id=?',(d['id'],)).fetchone()[0]); a['expires_at']=(utcnow()-timedelta(seconds=1)).isoformat(); c.execute('UPDATE approvals SET payload=? WHERE decision_id=?',(json.dumps(a),d['id']))
    assert not verify(client,d,m)

def test_policy_change_invalidates(client,monkeypatch,tmp_path):
    import shutil
    config=tmp_path/'config'; shutil.copytree('config',config); monkeypatch.setenv('RG_CONFIG',str(config)); m=manifest(); d=submit(client,m)
    path=config/'policy.json'; p=json.loads(path.read_text()); p['version']='2.0'; path.write_text(json.dumps(p)); assert not verify(client,d,m)

def test_context_change_invalidates(client,monkeypatch,tmp_path):
    import shutil
    config=tmp_path/'config'; shutil.copytree('config',config); monkeypatch.setenv('RG_CONFIG',str(config)); m=manifest(); d=submit(client,m)
    path=config/'contexts.json'; p=json.loads(path.read_text()); p['checkout']['development']['exposure']=.9; path.write_text(json.dumps(p)); assert not verify(client,d,m)

def test_expired_decision(client,monkeypatch):
    import releaseguard.api as api
    m=manifest(); d=submit(client,m); monkeypatch.setattr(api,'utcnow',lambda:utcnow()+timedelta(hours=2)); assert not verify(client,d,m)

def test_all_scope_fields_checked(client):
    m=manifest(); d=submit(client,m)
    for key,val in {'digest':'sha256:'+'b'*64,'service':'internal-api','environment':'production','run_id':'different','commit':'different'}.items(): assert not verify(client,d,{**m,key:val})

def test_cli_remote_insecure_http_denied(monkeypatch):
    from releaseguard.cli import request
    monkeypatch.setenv('RG_URL','http://example.org'); monkeypatch.setenv('RG_CI_KEY','example')
    with pytest.raises(ValueError,match='HTTPS'): request('/api/assessments',{})
