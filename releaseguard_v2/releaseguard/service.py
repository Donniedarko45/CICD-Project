import os,json,re,uuid
from pathlib import Path
from datetime import timedelta
from .engine import *
from .adapters import parse,deduplicate
from .intel import load

def config():
    root=Path(os.environ.get('RG_CONFIG','config'))
    policy=Policy.model_validate_json((root/'policy.json').read_text())
    if policy.review>=policy.block: raise ValueError('Invalid policy thresholds')
    contexts=json.loads((root/'contexts.json').read_text())
    return policy,contexts

def evaluate(release,now=None):
    now=now or utcnow(); policy,contexts=config(); issues=[]; hard=[]; findings=[]; evidence=[]
    raw=contexts.get(release.service,{}).get(release.environment)
    if raw is None:
        issues.append('CONTEXT_MISSING'); ctx=Context(exposure=1,impact=1,control=0,owner='Unassigned')
    else: ctx=Context.model_validate(raw)
    if release.integrity=='invalid': hard.append('ARTIFACT_INTEGRITY_INVALID')
    elif release.integrity!='verified': issues.append('ARTIFACT_INTEGRITY_UNKNOWN')
    if release.evidence_mode=='synthetic' and os.getenv('RG_DEMO')!='1': hard.append('SYNTHETIC_EVIDENCE_NOT_PERMITTED')
    valid=set()
    for s in release.scans:
        evidence.append({'tool':s.tool,'digest':s.digest,'scanned_at':s.scanned_at.isoformat(),'status':s.status,'report_hash':fingerprint(s.report)})
        if s.digest!=release.digest: hard.append('ARTIFACT_DIGEST_MISMATCH'); continue
        if s.status!='success' or not fresh(s.scanned_at,now,policy.max_scan_age_hours): issues.append('SCAN_FAILED_OR_STALE:'+s.tool); continue
        try:
            findings.extend(parse(s.tool,s.report,live=release.evidence_mode=='live')); valid.add(s.tool)
        except (ValueError,TypeError,KeyError,AttributeError): issues.append('MALFORMED_SCAN:'+s.tool)
    issues.extend('SCAN_MISSING:'+t for t in set(policy.required_tools)-valid)
    intel=load(); has_cve=any(f.kind=='vulnerability' for f in findings)
    if has_cve:
        if intel.get('mode')=='demo' and os.getenv('RG_DEMO')!='1': issues.append('DEMO_INTELLIGENCE_NOT_PERMITTED')
        if not intel.get('fetched_at') or not fresh(intel['fetched_at'],now,policy.max_feed_age_hours) or not fresh(intel.get('source_as_of') or intel['fetched_at'],now,policy.max_feed_age_hours): issues.append('INTELLIGENCE_STALE_OR_MISSING')
    for f in findings:
        if f.kind=='vulnerability':
            v=intel.get('epss',{}).get(f.id)
            f.epss=float(v) if v is not None and 0<=float(v)<=1 else None
            f.kev=f.id in intel.get('kev',[])
    result=decide(deduplicate(findings),ctx,release.environment,policy,issues,hard)
    metadata=release.model_dump(mode='json',exclude={'scans'})
    result.update(release=metadata,context=ctx.model_dump(),policy_version=policy.version,policy_hash=fingerprint(policy.model_dump()),context_hash=fingerprint(ctx.model_dump()),intel_hash=fingerprint(intel),intel_mode=intel.get('mode'),evidence=evidence,created_at=now.isoformat(),expires_at=(now+timedelta(minutes=policy.decision_ttl_minutes)).isoformat(),id=str(uuid.uuid4()))
    return result
