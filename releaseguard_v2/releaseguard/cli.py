import argparse,json,os,sys,urllib.request,urllib.error,hashlib
from pathlib import Path
from .engine import Release
from .intel import refresh
from .adapters import parse

def request(path,body):
    url=os.environ.get('RG_URL','http://127.0.0.1:8000').rstrip('/')+path
    from urllib.parse import urlsplit
    parts=urlsplit(url)
    if parts.scheme!='https' and not (parts.scheme=='http' and parts.hostname in ('127.0.0.1','localhost','::1')): raise ValueError('HTTPS required for remote gate')
    req=urllib.request.Request(url,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer '+os.environ['RG_CI_KEY']},method='POST')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): return None
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=20) as r: return json.load(r)
def main():
    p=argparse.ArgumentParser(description='ReleaseGuard fail-closed CLI'); sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('assess'); a.add_argument('manifest'); a.add_argument('--output',default='decision.json')
    v=sub.add_parser('verify'); v.add_argument('decision'); v.add_argument('manifest'); v.add_argument('--artifact',required=True,help='Actual bytes to deploy, not just the manifest')
    r=sub.add_parser('refresh'); r.add_argument('manifest'); r.add_argument('--output',default=os.getenv('RG_INTEL','data/intelligence.json'))
    args=p.parse_args()
    try:
        m=Release.model_validate_json(Path(args.manifest).read_text())
        if args.command=='refresh':
            cves=[f.id for s in m.scans if s.tool=='trivy' and s.status=='success' for f in parse(s.tool,s.report) if f.id.startswith('CVE-')]; print('Refreshed',len(refresh(cves,args.output)['epss']),'EPSS entries'); return 0
        if args.command=='assess':
            result=request('/api/assessments',m.model_dump(mode='json')); Path(args.output).write_text(json.dumps(result,indent=2)); print(result['status'],result['risk'],result['id']); return {'ALLOW':0,'REVIEW':3,'BLOCK':4}[result['status']]
        with open(args.artifact,'rb') as artifact:
            actual='sha256:'+hashlib.file_digest(artifact,'sha256').hexdigest()
        if actual!=m.digest:
            print('Artifact bytes changed; deployment denied',file=sys.stderr); return 5
        d=json.loads(Path(args.decision).read_text()); payload={k:getattr(m,k) for k in ('digest','service','environment','run_id','commit')}; result=request('/api/assessments/'+d['id']+'/verify',payload); print(result); return 0 if result['allowed'] else 5
    except Exception as exc: print('Gate unavailable or invalid:',type(exc).__name__,file=sys.stderr); return 10
if __name__=='__main__': sys.exit(main())
