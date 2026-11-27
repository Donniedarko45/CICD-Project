"""Generate synthetic scenarios; optionally submit to a running local gate."""
import json,sys,os
from pathlib import Path
from releaseguard.engine import utcnow
from releaseguard.cli import request

def manifest(environment='development',severity=8,cve='CVE-2099-10001',secret=False,integrity='verified',missing=False,run_id='demo'):
    digest='sha256:'+'a'*64; now=utcnow().isoformat()
    scans=[('trivy',{'Results':[{'Target':'demo-image','Vulnerabilities':[{'VulnerabilityID':cve,'PkgName':'demo-lib','InstalledVersion':'1.0','FixedVersion':'1.1','CVSS':{'nvd':{'V3Score':severity}}}]}]}),('semgrep',{'results':[],'errors':[]}),('gitleaks',[{'RuleID':'demo-token','File':'config.py','StartLine':12,'Secret':'REDACTED-SYNTHETIC'}] if secret else [])]
    return {'evidence_mode':'synthetic','service':'checkout','environment':environment,'run_id':run_id,'commit':'demo-commit','digest':digest,'integrity':integrity,'scans':[{'tool':t,'digest':digest,'scanned_at':now,'status':'success','report':r} for t,r in scans if not (missing and t=='semgrep')]}
def seed(path):
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True); now=utcnow().isoformat(); p.write_text(json.dumps({'mode':'demo','fetched_at':now,'source_as_of':now,'kev':['CVE-2099-10002'],'epss':{'CVE-2099-10001':.2,'CVE-2099-10002':.9,'CVE-2099-10003':.01}},indent=2))
def main():
    seed(os.getenv('RG_INTEL','data/intelligence.json'))
    scenarios={'dev-allow':manifest(run_id='dev-allow'),'prod-review':manifest('production',run_id='prod-review'),'prod-block':manifest('production',9.8,'CVE-2099-10002',run_id='prod-block'),'secret-block':manifest(secret=True,run_id='secret-block'),'missing-review':manifest(missing=True,run_id='missing-review')}
    for name,m in scenarios.items():
        Path('examples').mkdir(exist_ok=True)
        Path('examples',name+'.json').write_text(json.dumps(m,indent=2))
        if '--submit' in sys.argv:
            result=request('/api/assessments',m); print(name,result['status'],result['risk'])
    print('Synthetic demo manifests generated in examples/. Never use demo intelligence for a real gate.')
if __name__=='__main__': main()
