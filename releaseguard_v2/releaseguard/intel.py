"""Snapshot-based threat intelligence; no network dependence during decisions."""
import json, os, urllib.request, urllib.parse, re
from pathlib import Path
from .engine import utcnow, fresh
KEV='https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS='https://api.first.org/data/v1/epss'
def load():
    path=Path(os.environ.get('RG_INTEL','data/intelligence.json'))
    if not path.exists(): return {'mode':'missing','fetched_at':None,'kev':[],'epss':{}}
    return json.loads(path.read_text())
def fetch(url):
    with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'ReleaseGuard research prototype'}),timeout=30) as r: return json.load(r)
def refresh(cves,path):
    ids=sorted(set(cves))
    if not all(re.fullmatch(r'CVE-\d{4}-\d{4,}',x) for x in ids): raise ValueError('Invalid CVE')
    catalog=fetch(KEV); epss={}; dates=[]
    if not isinstance(catalog.get('vulnerabilities'),list) or not catalog['vulnerabilities']: raise ValueError('Invalid KEV catalog')
    if catalog.get('count')!=len(catalog['vulnerabilities']): raise ValueError('Incomplete KEV catalog')
    for i in range(0,len(ids),80):
        result=fetch(EPSS+'?'+urllib.parse.urlencode({'cve':','.join(ids[i:i+80]),'limit':100}))
        for row in result['data']:
            epss[row['cve']]=float(row['epss']); dates.append(row['date'])
    from datetime import datetime, timezone
    # KEV is a cumulative catalog; an unchanged publication date is not a stale retrieval.
    kev_date=datetime.fromisoformat(catalog['dateReleased'].replace('Z','+00:00'))
    if kev_date.tzinfo is None or kev_date>utcnow(): raise ValueError('Invalid KEV publication date')
    stamps=[utcnow()]
    stamps.extend(datetime.fromisoformat(d).replace(tzinfo=timezone.utc) for d in dates)
    data={'mode':'live','fetched_at':utcnow().isoformat(),'source_as_of':min(stamps).isoformat(),'kev_published_at':kev_date.isoformat(),'kev':[x['cveID'] for x in catalog['vulnerabilities']], 'epss':epss,'sources':[KEV,EPSS]}
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True)
    from tempfile import NamedTemporaryFile
    with NamedTemporaryFile(mode='w',dir=p.parent,delete=False,encoding='utf-8') as f:
        tmp=Path(f.name); json.dump(data,f)
    try: tmp.replace(p)
    finally: tmp.unlink(missing_ok=True)
    return data
