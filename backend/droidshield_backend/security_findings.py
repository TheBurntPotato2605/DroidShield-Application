"""Optional static interpretation of already validated states; no extraction or scoring."""
import json
from functools import lru_cache
from pathlib import Path

SCHEMA = 'droidshield-security-findings/1'
MAX_BYTES = 196608

@lru_cache(maxsize=1)
def knowledge():
    return json.loads(Path(__file__).with_name('security_kb.json').read_text(encoding='utf8'))

@lru_cache(maxsize=1)
def content():
    return json.loads(Path(__file__).with_name('security_content.json').read_text(encoding='utf8'))

def individual(i):
    kb = knowledge()
    e = kb['entries'].get(str(i))
    if not e: return None
    out = dict(e, **kb['semantics'][e['semantic_id']])
    if e['evidence_kind'] == 'pscout_requested_api':
        out['interpretation'] += ' An API mapped by historical PScout to this permission was referenced and the permission was requested. This is not runtime permission use.'
    elif e['evidence_kind'] == 'permission_declaration':
        out['interpretation'] += ' The manifest contains a uses-permission declaration; this does not establish that permission was granted.'
    return out

def matches(rule, present):
    return (not rule['any_of'] or bool(present.intersection(rule['any_of']))) and all(present.intersection(group) for group in rule['all_of'])

def evaluate(states):
    kb = knowledge()
    present = {i for i, value in states.items() if type(i) is int and value == 'present'}
    explanations = [individual(i) for i in sorted(present) if str(i) in kb['entries']]
    findings = {}
    for rule in kb['rules']:
        if not matches(rule, present):
            continue
        ids = sorted(present.intersection(rule['any_of'] + [i for group in rule['all_of'] for i in group]))
        category = rule['category']
        if category not in findings:
            findings[category] = {k:rule[k] for k in ('category','title','interpretation','legitimate_uses','limitations')}
            findings[category].update(id=category, feature_ids=[], matched_rules=[])
        f = findings[category]
        f['feature_ids'] = sorted(set(f['feature_ids'] + ids))
        f['matched_rules'].append(rule['id'])
        f['legitimate_uses'] = sorted(set(f['legitimate_uses'] + rule['legitimate_uses']))
        f['limitations'] = sorted(set(f['limitations'] + rule['limitations']))
        f['title'] = category.replace('_',' ').title()
    for finding in findings.values():
        prose=content()['categories'][finding['category']]
        finding.update(prose)
        evidence=[individual(i) for i in finding['feature_ids']]
        # Describe only semantics belonging to actual matched IDs. Deduplicate shared
        # definitions; the full exact evidence list remains available below the prose.
        details=list(dict.fromkeys(e['interpretation'] for e in evidence))
        finding['interpretation'] += ' Matched evidence: ' + ' '.join(details[:2])
        kinds={e['evidence_kind'] for e in evidence}
        if kinds=={'permission_declaration'}:
            finding['limitations']=finding['limitations']+['Only manifest declarations matched; permission grant or API use is not established.']
        elif any('pscout' in k for k in kinds):
            finding['limitations']=finding['limitations']+['Historical PScout mapping reflects API-reference/manifest relationships, not verified runtime permission use.']
        finding['references']=sorted({ref for e in evidence for ref in e['references']})
        finding['trigger_evidence'] = [{k:individual(i)[k] for k in ('feature_id','token','evidence_kind','title')} for i in finding['feature_ids']]
    out = dict(schema=SCHEMA,kb_version=kb['version'],rules_version=kb.get('rules_version',kb['version']),status='available',
               explanations=explanations[:30],findings=list(findings.values()),
               total_explanations=len(explanations),total_findings=len(findings),observed_features=len(present),
               unreviewed_observed=len(present)-len(explanations),truncated=len(explanations)>30,
               remaining_access='features endpoint: state=present; each item includes optional security_explanation')
    while len(json.dumps(out,ensure_ascii=True).encode()) > MAX_BYTES:
        out['truncated'] = True
        if out['explanations']: out['explanations'].pop()
        elif out['findings']: out['findings'].pop()
        else: raise ValueError('security response bound')
    return out

def safe_evaluate(states):
    try:
        if states is None:
            raise ValueError('no validated states')
        return evaluate(states)
    except Exception:
        return dict(schema=SCHEMA,kb_version=None,rules_version=None,status='unavailable',explanations=[],findings=[],truncated=False)

def safe_individual(i, state):
    try:
        return individual(i) if state == 'present' else None
    except Exception:
        return None
