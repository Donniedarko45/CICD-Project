"""Small authored scenario suite; labels are illustrative rubric labels, not expert/real-world data."""
import csv,json,os,time,tempfile,statistics
from pathlib import Path
from scripts.demo import manifest,seed
from releaseguard.engine import Release
from releaseguard.service import evaluate
# Explicit case labels reflect scenario narratives, not fitted model outputs.
CASES=[('isolated high severity','development',8,'CVE-2099-10001',False,'ALLOW'),('public high severity','production',8,'CVE-2099-10001',False,'REVIEW'),('known exploited public','production',9.8,'CVE-2099-10002',False,'BLOCK'),('secret in dev','development',2,'CVE-2099-10003',True,'BLOCK'),('low threat isolated','development',3,'CVE-2099-10003',False,'ALLOW'),('low threat public','production',3,'CVE-2099-10003',False,'REVIEW'),('severe isolated low threat','development',9.5,'CVE-2099-10003',False,'ALLOW'),('severe public low threat','production',9.5,'CVE-2099-10003',False,'REVIEW'),('exploited in isolated dev','development',8,'CVE-2099-10002',False,'REVIEW'),('exploited in staging','staging',9.5,'CVE-2099-10002',False,'REVIEW'),('high public high threat','production',9.5,'CVE-2099-10002',False,'BLOCK'),('low staging low threat','staging',2,'CVE-2099-10003',False,'ALLOW')]
def main():
    rows=[]; lat=[]
    with tempfile.TemporaryDirectory() as tmp:
        os.environ['RG_INTEL']=tmp+'/intel.json'; os.environ['RG_DEMO']='1'; seed(os.environ['RG_INTEL'])
        for name,env,sev,cve,secret,label in CASES:
            m=Release.model_validate(manifest(env,sev,cve,secret)); d=evaluate(m); epss=d['findings'][0]['epss'] if not secret else .01
            severity='BLOCK' if secret or sev>=7 else 'ALLOW'
            threat='BLOCK' if secret or cve.endswith('10002') or (sev>=7 and epss>=.5) else ('REVIEW' if sev>=7 else 'ALLOW')
            rows.append(dict(scenario=name,environment=env,severity=sev,expected=label,severity_only=severity,threat_aware=threat,context_aware=d['status'],risk=d['risk']))
            for _ in range(30):
                t=time.perf_counter(); evaluate(m); lat.append((time.perf_counter()-t)*1000)
    metrics={}
    for k in ('severity_only','threat_aware','context_aware'):
        metrics[k]={'correct':sum(r[k]==r['expected'] for r in rows),'unsafe_auto_allows':sum(r[k]=='ALLOW' and r['expected']!='ALLOW' for r in rows),'false_blocks':sum(r[k]=='BLOCK' and r['expected']!='BLOCK' for r in rows)}
    result={'dataset':'12 authored synthetic scenarios; not independent expert labels','n':len(rows),'metrics':metrics,'in_process_latency_ms':{'samples':len(lat),'median':round(statistics.median(lat),3),'p95':round(sorted(lat)[int(.95*len(lat))-1],3)},'limitation':'Excludes HTTP, database, scanning, live feeds; no generalization claim.'}
    Path('reports').mkdir(exist_ok=True); Path('reports/evaluation.json').write_text(json.dumps(result,indent=2));
    with open('reports/scenarios.csv','w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0]); w.writeheader(); w.writerows(rows)
    print(json.dumps(result,indent=2))
if __name__=='__main__': main()
