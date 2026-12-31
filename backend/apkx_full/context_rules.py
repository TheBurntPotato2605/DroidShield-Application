"""Small reviewed data table over exact feature IDs AND full target signatures.

Uses exact reference semantics. No inference from a shared method name or permission.
This Python data module is included in the extractor source identity.
"""
VERSION='1.0.0'
HTTP_REFERENCE='https://hc.apache.org/httpcomponents-client-4.5.x/current/httpclient/apidocs/org/apache/http/client/methods/HttpPost.html'
MAX_CONTEXTS=6
HTTP_SIGNATURES=tuple('Lorg/apache/http/client/methods/HttpPost;-><init>'+s for s in ('()V','(Ljava/lang/String;)V','(Ljava/net/URI;)V'))
LIMITATIONS=['References share one decoded file, class and full caller method signature. This does not establish execution order, reachability, a call chain, data flow, transmission, malicious intent or runtime execution.',
             'Only supported API signatures and bounded captured witnesses are evaluated. No match does not establish absence.']
RULES=(
 dict(id='subscriber_http_construction',feature_id=3098,target='Landroid/telephony/TelephonyManager;->getSubscriberId()Ljava/lang/String;',title='Subscriber information and HTTP request construction',legitimate_uses=['Carrier account integration and independent network requests may legitimately occur in one method.']),
 dict(id='device_http_construction',feature_id=3096,target='Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;',title='Telephony device information and HTTP request construction',legitimate_uses=['Legacy device management and independent network requests may legitimately occur in one method.']),
 dict(id='sms_http_construction',feature_id=3095,target='Landroid/telephony/SmsMessage;->getMessageBody()Ljava/lang/String;',title='SMS content access and HTTP request construction',legitimate_uses=['Messaging integration and independent network requests may legitimately occur in one method.']),
)

def location_key(row):return (row['smali_file'],row['smali_line'],row['target_signature'])
def method_key(row):return (row['smali_file'],row['caller_class'],row['caller_signature'])

def matches(rows):
 """Positive witness pairs only; never asserts completeness or negative behavior."""
 groups={}
 for row in rows:groups.setdefault(method_key(row),[]).append(row)
 result=[]
 for key,locations in sorted(groups.items()):
  ordered=sorted(locations,key=location_key)
  http=next((r for r in ordered if 3119 in r['feature_ids'] and r['target_signature'] in HTTP_SIGNATURES),None)
  if http is None:continue
  for rule in RULES:
   source=next((r for r in ordered if rule['feature_id'] in r['feature_ids'] and r['target_signature']==rule['target']),None)
   if source is not None:result.append((rule,[source,http]))
 return result

def findings(locations):
 out=[]
 for rule,rows in matches(locations)[:MAX_CONTEXTS]:
  out.append(dict(id=rule['id'],title=rule['title'],interpretation='Both API references occur within the same static method. HTTP request construction alone does not establish that a request was sent or contained the accessed information.',
   legitimate_uses=rule['legitimate_uses'],limitations=LIMITATIONS,feature_ids=[rule['feature_id'],3119],references=[HTTP_REFERENCE],
   smali_file=rows[0]['smali_file'],caller_class=rows[0]['caller_class'],caller_signature=rows[0]['caller_signature'],
   location_indices=[locations.index(r) for r in rows]))
 return dict(version=VERSION,status='available',complete=False,findings=out,
  limitation='Positive bounded same-method witnesses only; no exhaustive or negative claim is supported.')
