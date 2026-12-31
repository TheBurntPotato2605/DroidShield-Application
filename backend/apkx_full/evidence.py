"""Bounded read-only observer of the existing Smali stream. Never changes feature sets.

Only complete, anchored invoke instructions in a well-formed class/method context
are eligible. Historical pattern-only features can remain present without evidence.
One instruction per excerpt avoids exporting unrelated embedded string literals.
"""
from __future__ import annotations
import re
from collections import defaultdict
from functools import lru_cache
from apkx import grammar
from .smali_features import ANDROID_SUSPICIOUS,OTHER_SUSPICIOUS
from .context_rules import matches,location_key,MAX_CONTEXTS,RULES,HTTP_SIGNATURES

# Finite work budgets, independent of output/serialized counter bounds.
# Selected by engineering benchmarks; never stop the core stream.
MAX_LINES=5000000
MAX_INVOCATIONS=1000000
MAX_LOOKUP_CACHE=256
MAX_LINE_LENGTH=4096
MAX_IDENTIFIER=512
MAX_PATH=256
MAX_PER_FEATURE=2
MAX_LOCATIONS=50
CLASS=r'L[A-Za-z0-9_$/-]+;'
TYPE=rf'(?:\[*[ZBSCIJFD]|\[*{CLASS})'
METHOD=rf'(?P<name>[A-Za-z0-9_$<>-]+)\((?:{TYPE})*\)(?:V|{TYPE})'
METHOD_RX=re.compile(METHOD)
INVOKE=re.compile(rf'^invoke-(?:virtual|super|direct|static|interface)(?:/range)?\s+\{{[vp0-9.,\s]*\}},\s*(?P<class>{CLASS})->(?P<method>{METHOD})$')
# Valid array clone form shown by AOSP's smali Enum example. It has no
# attributable catalogue API target; it must never become a component-class call.
ARRAY_CLONE=re.compile(rf'^invoke-virtual(?:/range)?\s+\{{[vp0-9.,\s]*\}},\s*(?P<class>\[+(?:[ZBSCIJFD]|{CLASS}))->(?P<method>clone\(\)Ljava/lang/Object;)$')
CLASS_RX=re.compile(CLASS)
PATH_RX=re.compile(r'smali(?:_classes[0-9]+)?/[A-Za-z0-9_$/.-]+\.smali')

def valid_path(value):
 return isinstance(value,str) and len(value)<=MAX_PATH and bool(PATH_RX.fullmatch(value)) and all(p not in ('','.', '..') for p in value.split('/'))

def parse_invoke(text):
 if not isinstance(text,str) or len(text)>MAX_IDENTIFIER:return None
 return INVOKE.fullmatch(text) or ARRAY_CLONE.fullmatch(text)

def supported_text(value,limit=512):
 return isinstance(value,str) and 0<len(value)<=limit and value.isascii() and value.isprintable()

def matching_ids(mapping,perm_map,requested,target_class,method_signature):
 """Exact historical scanner projection, restricted to this actual API target."""
 if target_class.startswith('['):return []  # array clone is not a component API invocation
 api_class=target_class[:-1];api_name=method_signature.split('(',1)[0];values=[]
 target=target_class+'->'+method_signature
 if api_class.startswith('Landroid'):
  if api_name in ANDROID_SUSPICIOUS:values.append(('SuspiciousApi',f'{api_class}.{api_name}'))
  norm=api_class.replace('/','.').replace('Landroid','android').strip()
  perm=perm_map.get(norm.lower()+api_name.lower())
  if perm:values.append(('UsedPermissions',perm) if perm in requested else ('RestrictedApi',f'{norm}.{api_name}'))
 for literal in OTHER_SUSPICIOUS:
  if ';->' not in literal:
   supported=target_class[:-1]==literal
  else:
   owner,pattern=literal.split(';->',1)
   supported=target_class==owner+';' and (method_signature.startswith(pattern) if '(' in pattern else api_name==pattern)
  if supported:values.append(('SuspiciousApi',literal))
 return sorted({i for family,value in values if (i:=mapping.lookup(grammar.make_token(family,value))) is not None})

class EvidenceObserver:
 def __init__(self,mapping,perm_map,requested,max_lines=MAX_LINES,max_invocations=MAX_INVOCATIONS):
  self.mapping,self.perm_map,self.requested=mapping,perm_map,requested
  self.max_lines=max_lines;self.lines=0;self.complete=True;self.reason='complete';self.failed=False
  self.counts=defaultdict(int);self.samples=defaultdict(list);self.unsupported_contexts=0
  self.file=None;self.caller_class=None;self.method=None;self.debug=None;self.annotation=0;self.bad_method=False
  self.method_counts=defaultdict(int);self.method_samples=defaultdict(list)
  self.context_witnesses=[];self.context_count=0
  self.method_context={};self.context_omitted=False
  if type(max_lines) is not int or not 1<=max_lines<=MAX_LINES:raise ValueError('line budget')
  if type(max_invocations) is not int or not 1<=max_invocations<=MAX_INVOCATIONS:raise ValueError('invoke budget')
  self.max_invocations=max_invocations;self.invocations=0;self.exhausted=False
  self.incomplete_reasons=set();self.budget_reason=None
  self.lookup=lru_cache(maxsize=MAX_LOOKUP_CACHE)(lambda cls,method:tuple(matching_ids(mapping,perm_map,requested,cls,method)))

 def reset_method(self):
  self.method_counts.clear();self.method_samples.clear()
  self.method_context.clear()

 def commit_method(self):
  if self.bad_method:return
  # Evaluate completed methods before global excerpt selection. At most six pairs
  # are retained; they share the same 50-location/64 KiB transport budget.
  for _,witnesses in matches(list(self.method_context.values())):
   if self.context_count>=MAX_CONTEXTS:self.context_omitted=True;break
   self.context_count+=1;self.context_witnesses.extend(witnesses)
  for i,n in self.method_counts.items():
   self.counts[i]+=n
   for location in self.method_samples[i]:
    if len(self.samples[i])<MAX_PER_FEATURE:self.samples[i].append(location)

 def incomplete(self,reason):
  self.complete=False
  self.incomplete_reasons.add(reason)  # fixed implementation-defined codes, no APK strings
  if self.reason=='complete' or reason=='scan_limit':self.reason=reason

 def exhaust(self,reason):
  self.exhausted=True;self.budget_reason=reason;self.incomplete('scan_limit')
  self.reset_method();self.method=None;self.annotation=0

 def iter_lines(self,lines,relative_path):
  self.file=relative_path;self.caller_class=None;self.method=None;self.debug=None;self.annotation=0;self.bad_method=False
  self.reset_method()
  path_ok=valid_path(relative_path)
  if not path_ok:self.incomplete('unsupported_context')
  for number,raw in enumerate(lines,1):
   if not self.failed and not self.exhausted and path_ok:
    try:self.observe(raw,number)
    except Exception:
     # Optional observer failure cannot turn a valid core extraction into failure.
     self.failed=True;self.incomplete('observer_error');self.samples.clear();self.counts.clear()
   yield raw
  if self.method is not None or self.annotation:self.incomplete('malformed_context')
  self.reset_method()

 def observe(self,raw,number):
  self.lines+=1
  if self.lines>self.max_lines:self.exhaust('physical_lines');return
  if len(raw)>MAX_LINE_LENGTH:self.incomplete('field_limit');return
  # Most Smali consists of labels, operands, blank lines or ordinary instructions.
  # Only directives and invoke-* can affect this observer's context/evidence.
  text=raw.lstrip()
  if not text or text[0] not in '.i':return
  if text[0]=='.' and not text.startswith(('.class ','.method ','.end ','.line ','.annotation ','.subannotation ')):return
  if text[0]=='i' and not text.startswith('invoke-'):return
  text=text.rstrip()
  if text.startswith(('.annotation ','.subannotation ')):self.annotation+=1;return
  if text in ('.end annotation','.end subannotation'):self.annotation=max(0,self.annotation-1);return
  if self.annotation:return
  if text.startswith('.class '):
   if self.method is not None:self.incomplete('malformed_context')
   self.caller_class=text.split()[-1];self.method=None
   self.reset_method()
   if not CLASS_RX.fullmatch(self.caller_class) or len(self.caller_class)>256:self.caller_class=None;self.incomplete('unsupported_context')
   return
  if text.startswith('.method '):
   nested=self.method is not None
   self.reset_method()
   if nested:self.incomplete('malformed_context')
   signature=text.split()[-1];match=METHOD_RX.fullmatch(signature)
   self.method=signature if match and len(signature)<=MAX_IDENTIFIER else ''
   self.bad_method=nested or not self.method;self.debug=None
   if not self.method:self.incomplete('malformed_context')
   return
  if text=='.end method':
   if self.method is not None:self.commit_method()
   else:self.incomplete('malformed_context')
   self.method=None;self.bad_method=False;self.debug=None;self.reset_method();return
  if text.startswith('.line '):
   value=text[6:];self.debug=int(value) if value.isascii() and value.isdigit() and len(value)<=7 else None;return
  if not text.startswith('invoke-'):return
  self.invocations+=1
  if self.invocations>self.max_invocations:self.exhaust('invocations');return
  if not self.caller_class or not self.method or self.bad_method:
   self.unsupported_contexts+=1;self.incomplete('malformed_context');return
  # Strip a comment only; never export const-string operands or surrounding code.
  instruction=text.split('#',1)[0].rstrip();match=parse_invoke(instruction)
  if not match:self.unsupported_contexts+=1;self.incomplete('unsupported_instruction');return
  # The schema accepts printable ASCII only. Preserve original supported text;
  # do not normalize tabs/control characters and label the rewrite as evidence.
  if not supported_text(instruction) or not supported_text(match['class'],256):
   self.unsupported_contexts+=1;self.incomplete('unsupported_instruction');return
  if match['class'].startswith('['):return
  # Non-Android calls are relevant only to the fixed historical literal list.
  # Still parse all invocations first, so unsupported forms cannot imply completeness.
  if not match['class'].startswith('Landroid') and not any(literal in instruction for literal in OTHER_SUSPICIOUS):return
  ids=self.lookup(match['class'],match['method'])
  if not ids:return
  for i in ids:self.method_counts[i]+=1
  target=match['class']+'->'+match['method']
  context_key=None
  if 3119 in ids and target in HTTP_SIGNATURES:context_key='http'
  else:
   for rule in RULES:
    if rule['feature_id'] in ids and target==rule['target']:context_key=rule['id'];break
  need_context=context_key is not None and context_key not in self.method_context
  if not need_context and all(len(self.method_samples[i])>=MAX_PER_FEATURE for i in ids):return
  location=dict(feature_ids=list(ids),kind='api_reference',caller_class=self.caller_class,caller_method=self.method.split('(',1)[0],
   caller_signature=self.method,target_class=match['class'],target_signature=match['class']+'->'+match['method'],
   smali_file=self.file,smali_line=number,debug_line=self.debug,excerpt=[dict(line=number,text=instruction)])
  if need_context:self.method_context[context_key]=location
  for i in ids:
   if len(self.method_samples[i])<MAX_PER_FEATURE:self.method_samples[i].append(location)

 def result(self,states):
  if self.failed:return dict(status='unavailable',reason='observer_error',scan_complete=False,truncated=False,locations=[],observations=[],unsupported_contexts=self.unsupported_contexts)
  counts={i:n for i,n in self.counts.items() if states[i]=='present'}
  selected=[];seen=set()
  witnesses={location_key(r):r for r in self.context_witnesses if all(j in counts for j in r['feature_ids'])}
  # Feature coverage first, repeated references second. File traversal is sorted.
  for round_index in range(MAX_PER_FEATURE):
   for i in sorted(counts):
    rows=self.samples[i]
    if len(rows)<=round_index:continue
    row=rows[round_index];key=(row['smali_file'],row['smali_line'],row['target_signature'])
    if key in seen:continue
    limit=MAX_LOCATIONS-len(witnesses) if round_index==0 else MAX_LOCATIONS
    if len(selected)>=limit:break
    seen.add(key);selected.append(dict(row,feature_ids=[j for j in row['feature_ids'] if j in counts]))
   if round_index==0:
    for key,row in sorted(witnesses.items()):
     if key not in seen and len(selected)<MAX_LOCATIONS:seen.add(key);selected.append(dict(row))
  selected.sort(key=lambda x:(x['smali_file'],x['smali_line'],x['target_signature']))
  captured={i:sum(i in x['feature_ids'] for x in selected) for i in counts}
  return dict(status='available',reason=self.reason,scan_complete=self.complete,
   truncated=not self.complete or self.context_omitted or any(counts[i]>captured[i] for i in counts),locations=selected,
   observations=[dict(feature_id=i,total_locations=counts[i] if self.complete else None,captured_locations=captured[i]) for i in sorted(counts)],unsupported_contexts=self.unsupported_contexts)
