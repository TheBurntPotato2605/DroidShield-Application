"""Optional evidence boundary AFTER independent core record validation."""
from functools import lru_cache
from pathlib import Path
import json

def unavailable(reason='missing',status='unavailable'):
 return dict(schema='droidshield-code-evidence/1',status=status,reason=reason,scan_complete=False,truncated=False,locations=[],observations=[],unsupported_contexts=0)

@lru_cache(maxsize=1)
def resources():
 from apkx.grammar import load_mapping
 from apkx_full.extractor_full import load_resources
 return load_mapping(Path(__file__).resolve().parents[1]/'apkx/reference/feature_mapping.csv'),load_resources()[0]

def validate_optional(raw,transport_status,*,job_id,sha,core_bytes,identity,states):
 if raw is None:return unavailable('rejected' if transport_status=='invalid' else 'missing','invalid' if transport_status=='invalid' else 'unavailable')
 try:
  from apkx_full.evidence_schema import parse
  mapping,perms=resources()
  body=parse(raw,job_id=job_id,apk_sha256=sha,core_bytes=core_bytes,identity=identity,states=states,mapping=mapping,perm_map=perms)
  # Binding hashes and operational job identity remain private; UI receives only evidence.
  public={k:body[k] for k in ('schema','status','reason','scan_complete','truncated','locations','observations','unsupported_contexts')}
  if body['status']=='available':
   from apkx_full.context_rules import findings
   public['same_method']=findings(body['locations'])
  return public
 except Exception:
  return unavailable('rejected','invalid')

def attach(security,evidence):
    from .security_findings import MAX_BYTES
    from .security_findings import content,individual
    import copy
    view=copy.deepcopy(evidence) if evidence is not None else unavailable('not_collected')
    if view.get('status')=='available':
        # Presentation metadata only: bound instruction bytes/locations are untouched.
        notes=[]
        for index,row in enumerate(view['locations']):
            target=row['target_signature'];notes_for_target=[];refs=set()
            for i in row['feature_ids']:
                e=individual(i)
                if not e:continue
                token=e['token'].split('_',1)[1]
                normalized=target.split('->',1)[0].rstrip(';').replace('/','.').lstrip('L')+'.'+target.split('->',1)[1].split('(',1)[0]
                if token.replace('/','.').replace(';->','.').lstrip('L')==normalized:
                    notes_for_target.append(e['interpretation']);refs.update(e['references'])
            notes.append(dict(location_index=index,interpretation=' '.join(dict.fromkeys(notes_for_target)) if notes_for_target else '',references=sorted(refs)))
        view['location_interpretations']=notes
        same=view.get('same_method')
        if same:
            for finding in same['findings']:
                if finding['id'] in content()['contextual']:finding.update(content()['contextual'][finding['id']])
            same['interpretation_version']=content()['version']
    security['code_evidence']=view
    while len(json.dumps(security,ensure_ascii=True).encode())>MAX_BYTES:
        security['truncated']=True
        if security['explanations']:security['explanations'].pop()
        elif security['findings']:security['findings'].pop()
        else:
            security['code_evidence']=unavailable('size_limit');break
    return security
