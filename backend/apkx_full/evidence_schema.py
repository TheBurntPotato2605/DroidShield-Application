"""Closed, bounded optional sidecar contract. The core record schema is untouched."""
from __future__ import annotations
import hashlib,json,re
from .evidence import CLASS_RX,METHOD_RX,parse_invoke,valid_path,matching_ids,supported_text

SCHEMA='droidshield-code-evidence/1'
MAX_BYTES=65536
MAX_LOCATIONS=50
MAX_OBSERVATIONS=600
MAX_SERIALIZED_COUNT=10000000  # finite contract bound; not an observer work budget
KEYS={'schema','job_id','apk_sha256','core_sha256','extractor_identity','status','reason','scan_complete','truncated','locations','observations','unsupported_contexts'}
LOCATION_KEYS={'feature_ids','kind','caller_class','caller_method','caller_signature','target_class','target_signature','smali_file','smali_line','debug_line','excerpt'}
REASONS={'complete','scan_limit','field_limit','unsupported_context','malformed_context','unsupported_instruction','observer_error','not_collected','size_limit'}

class EvidenceError(ValueError):pass
def canonical(body):return json.dumps(body,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def require(test,reason):
 if not test:raise EvidenceError(reason)
def integer(n,low=0,high=MAX_SERIALIZED_COUNT):return type(n) is int and low<=n<=high
def text(value,limit=512):return supported_text(value,limit)
def no_duplicates(pairs):
 result={}
 for key,value in pairs:
  require(key not in result,'duplicate key');result[key]=value
 return result
def no_number(_):raise EvidenceError('non-integer JSON number')

def bind(payload,*,job_id,apk_sha256,core_bytes,identity):
 body=dict(payload,schema=SCHEMA,job_id=job_id,apk_sha256=apk_sha256,core_sha256=hashlib.sha256(core_bytes).hexdigest(),extractor_identity=identity)
 body['locations']=[dict(x) for x in body['locations']]
 body['observations']=[dict(x) for x in body['observations']]
 def recount():
  for row in body['observations']:row['captured_locations']=sum(row['feature_id'] in x['feature_ids'] for x in body['locations'])
 recount()
 while len(canonical(body))>MAX_BYTES:
  if not body['locations']:raise EvidenceError('metadata over limit')
  # Remove repeated locations before sacrificing coverage of another feature.
  counts={r['feature_id']:r['captured_locations'] for r in body['observations']}
  repeats=[i for i,x in enumerate(body['locations']) if all(counts[j]>1 for j in x['feature_ids'])]
  body['locations'].pop(repeats[-1] if repeats else -1);body['truncated']=True
  if body['reason']=='complete':body['reason']='size_limit'
  recount()
 return canonical(body)

def parse(raw,*,job_id,apk_sha256,core_bytes,identity,states,mapping,perm_map):
 require(type(raw) is bytes and len(raw)<=MAX_BYTES,'size')
 try:body=json.loads(raw.decode('utf8'),object_pairs_hook=no_duplicates,parse_float=no_number,parse_constant=no_number)
 except (ValueError,UnicodeError,RecursionError) as exc:raise EvidenceError('invalid JSON') from exc
 require(type(body) is dict and set(body)==KEYS,'keys')
 require(body['schema']==SCHEMA,'schema')
 for key,want in (('job_id',job_id),('apk_sha256',apk_sha256),('core_sha256',hashlib.sha256(core_bytes).hexdigest()),('extractor_identity',identity)):
  require(body[key]==want,'binding: '+key)
 require(isinstance(job_id,str) and re.fullmatch(r'an_[0-9a-f]{32}',job_id),'job id')
 require(all(re.fullmatch(r'[0-9a-f]{64}',body[k]) for k in ('apk_sha256','core_sha256','extractor_identity')),'hash')
 require(type(body['status']) is str and body['status'] in ('available','unavailable') and type(body['reason']) is str and body['reason'] in REASONS,'status')
 require(type(body['scan_complete']) is bool and type(body['truncated']) is bool,'flags')
 require(integer(body['unsupported_contexts']),'context count')
 require(type(body['locations']) is list and len(body['locations'])<=MAX_LOCATIONS,'locations')
 require(type(body['observations']) is list and len(body['observations'])<=MAX_OBSERVATIONS,'observations')
 if body['status']=='unavailable':require(not body['locations'] and not body['observations'] and not body['scan_complete'],'unavailable contents')
 requested={mapping.tokens[i].split('_',1)[1] for i in range(len(mapping.tokens)) if mapping.groups[i]=='RequestedPermission' and states.get(i)=='present'}
 seen=set();counts={}
 for row in body['locations']:
  require(type(row) is dict and set(row)==LOCATION_KEYS,'location keys')
  ids=row['feature_ids'];require(type(ids) is list and 1<=len(ids)<=8 and all(integer(i,0,4560) for i in ids) and ids==sorted(set(ids)),'feature IDs')
  require(row['kind']=='api_reference','kind')
  require(text(row['caller_class'],256) and CLASS_RX.fullmatch(row['caller_class']),'caller class')
  require(text(row['caller_signature']) and METHOD_RX.fullmatch(row['caller_signature']),'caller signature')
  require(row['caller_method']==row['caller_signature'].split('(',1)[0],'caller method')
  require(text(row['target_class'],256) and CLASS_RX.fullmatch(row['target_class']),'target class')
  require(text(row['target_signature']) and row['target_signature'].startswith(row['target_class']+'->'),'target signature')
  method=row['target_signature'].split('->',1)[1];require(METHOD_RX.fullmatch(method),'target method')
  require(valid_path(row['smali_file']),'relative Smali path')
  require(integer(row['smali_line'],1,10000000) and (row['debug_line'] is None or integer(row['debug_line'],0,9999999)),'line')
  excerpt=row['excerpt'];require(type(excerpt) is list and 1<=len(excerpt)<=8,'excerpt')
  # P1-Core deliberately exports just the matching instruction, no literals or context strings.
  require(len(excerpt)==1,'instruction-only excerpt')
  line=excerpt[0];require(type(line) is dict and set(line)=={'line','text'} and line['line']==row['smali_line'],'excerpt line')
  require(text(line['text']),'excerpt text');match=parse_invoke(line['text'])
  require(match is not None and match['class']+'->'+match['method']==row['target_signature'],'instruction attribution')
  allowed=matching_ids(mapping,perm_map,requested,row['target_class'],method)
  require(all(i in allowed and states.get(i)=='present' for i in ids),'feature attribution')
  key=(row['smali_file'],row['smali_line'],row['target_signature']);require(key not in seen,'duplicate location');seen.add(key)
  for i in ids:counts[i]=counts.get(i,0)+1
 obs={}
 for row in body['observations']:
  require(type(row) is dict and set(row)=={'feature_id','total_locations','captured_locations'},'observation keys')
  i=row['feature_id'];require(integer(i,0,4560) and i not in obs and states.get(i)=='present' and mapping.groups[i] in ('RestrictedApi','SuspiciousApi','UsedPermissions'),'observed feature')
  n=row['total_locations'];captured=row['captured_locations'];require(integer(captured,0,MAX_LOCATIONS) and captured==counts.get(i,0),'captured count')
  require((integer(n,1,MAX_SERIALIZED_COUNT) and n>=captured) if body['scan_complete'] else n is None,'total count')
  obs[i]=row
 require(set(counts)<=set(obs),'missing counts')
 require(body['truncated'] or (body['scan_complete'] and all(x['total_locations']==x['captured_locations'] for x in obs.values())) or body['status']=='unavailable','truncation')
 require(canonical(body)==raw,'non-canonical')
 return body
