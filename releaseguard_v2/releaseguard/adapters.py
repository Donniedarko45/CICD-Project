"""Supported scanner JSON formats. Never store source snippets or raw secrets."""
from .engine import Finding
SEVERITY={'UNKNOWN':5,'LOW':2,'MEDIUM':5,'MODERATE':5,'HIGH':8,'CRITICAL':9.5,'INFO':1,'WARNING':5,'ERROR':8}

def level(value): return SEVERITY.get(str(value).upper(),5)
def parse(tool,report,live=False):
    out=[]
    if tool=='trivy':
        if not isinstance(report,dict) or not isinstance(report.get('Results'),list): raise ValueError('Expected Trivy Results array')
        if not report['Results']: raise ValueError('No Trivy scan targets')
        for result in report['Results']:
            if not isinstance(result,dict) or not result.get('Target'): raise ValueError('Invalid Trivy target')
            if live and not result.get('Class'): raise ValueError('Missing Trivy target class')
            if result.get('Vulnerabilities') is not None and not isinstance(result['Vulnerabilities'],list): raise ValueError('Invalid vulnerabilities array')
            for v in result.get('Vulnerabilities') or []:
                scores=[float(x[k]) for x in (v.get('CVSS') or {}).values() if isinstance(x,dict) for k in ('V3Score','V4Score') if x.get(k) is not None]
                out.append(Finding(id=v['VulnerabilityID'],location=f"{result.get('Target','')}:{v.get('PkgName','')}@{v.get('InstalledVersion','')}",severity=max(scores) if scores else level(v.get('Severity')),source=tool,fix=v.get('FixedVersion') or 'Check vendor advisory'))
    elif tool=='semgrep':
        if not isinstance(report,dict) or not isinstance(report.get('results'),list) or report.get('errors'): raise ValueError('Invalid or incomplete Semgrep report')
        if live and not (isinstance(report.get('paths'),dict) and isinstance(report['paths'].get('scanned'),list) and report['paths']['scanned']): raise ValueError('No Semgrep scan coverage')
        for v in report['results']:
            out.append(Finding(id=v['check_id'],location=f"{v['path']}:{v['start']['line']}",severity=level(v.get('extra',{}).get('severity')),kind='code',epss=.5,source=tool,fix='Inspect rule and remediate code'))
    elif tool=='gitleaks':
        if not isinstance(report,list): raise ValueError('Expected Gitleaks array')
        for v in report:
            out.append(Finding(id=v['RuleID'],location=f"{v['File']}:{v['StartLine']}",severity=10,kind='secret',epss=1,source=tool,fix='Revoke and rotate credential; remove exposure'))
    else: raise ValueError('Unsupported scanner')
    return out

def deduplicate(findings):
    unique={}
    for f in findings:
        key=(f.kind,f.id,f.location)
        if key not in unique or f.severity>unique[key].severity: unique[key]=f
    return list(unique.values())
