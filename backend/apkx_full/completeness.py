"""Bounded DEX metadata/output cross-check for the pinned apktool contract.

Not a bytecode analyzer. Decoder success remains mandatory; compare each input
DEX's class descriptors and declared method counts with the one shared Smali
stream. Empty class sets are legitimate. A commutative SHA-256 fingerprint plus
class/method counts avoids retaining a set of every class or buffering methods.
DEX 041 containers/reverse-endian formats are not silently treated as empty.
"""
from __future__ import annotations
import hashlib,io,struct,time,zipfile
from apkx.extract import codes

MOD=1<<256
MAX_DESCRIPTOR_BYTES=65536  # metadata safety bound, not an observer/output limit

def fail():raise codes.parser_error('ERR-DECOMPILE')
def check_time(deadline):
 if time.monotonic()>deadline:raise codes.reject('REJECT-WALL')
def fingerprint(descriptor,methods):
 return int.from_bytes(hashlib.sha256((descriptor+'\0'+str(methods)).encode('utf-8')).digest(),'big')

class DexMetadata:
 def __init__(self,data,deadline):
  self.data=data;self.deadline=deadline
  if len(data)<112 or data[:8] not in tuple(b'dex\n'+v+b'\0' for v in (b'035',b'037',b'038',b'039',b'040')):fail()
  if self.u32(32)!=len(data) or self.u32(36)!=112 or self.u32(40)!=0x12345678:fail()
  self.strings,self.stringoff=self.table(56,4)
  self.types,self.typeoff=self.table(64,4)
  self.methods,_=self.table(88,8)
  self.classes,self.classoff=self.table(96,32)
 def u32(self,off):
  if off<0 or off+4>len(self.data):fail()
  return struct.unpack_from('<I',self.data,off)[0]
 def table(self,header,width):
  n,off=self.u32(header),self.u32(header+4)
  if n and (off<112 or off+n*width>len(self.data)):fail()
  if not n and off:fail()
  return n,off
 def uleb(self,off):
  n=0
  for k in range(5):
   if off>=len(self.data):fail()
   b=self.data[off];off+=1;n|=(b&127)<<(7*k)
   if not b&128:
    if n>0xffffffff:fail()
    return n,off
  fail()
 def descriptor(self,index):
  if index>=self.types:fail()
  string=self.u32(self.typeoff+index*4)
  if string>=self.strings:fail()
  off=self.u32(self.stringoff+string*4);units,off=self.uleb(off)
  end=self.data.find(b'\0',off,min(len(self.data),off+MAX_DESCRIPTOR_BYTES+1))
  if end<0:fail()
  try:
   s=self.data[off:end].replace(b'\xc0\x80',b'\0').decode('utf-8','surrogatepass')
   raw=s.encode('utf-16-le','surrogatepass')
   if len(raw)//2!=units:fail()
   s=raw.decode('utf-16-le')
  except UnicodeError:fail()
  if not s.startswith('L') or not s.endswith(';') or '\0' in s:fail()
  return s
 def summary(self):
  digest=methods=0
  for k in range(self.classes):
   if not k%256:check_time(self.deadline)
   off=self.classoff+32*k;desc=self.descriptor(self.u32(off));dataoff=self.u32(off+24)
   count=0
   if dataoff:
    values=[]
    for _ in range(4):n,dataoff=self.uleb(dataoff);values.append(n)
    count=values[2]+values[3]
    if count>self.methods:fail()
   methods+=count;digest=(digest+fingerprint(desc,count))%MOD
  return self.classes,methods,digest

class DecodeInventory:
 def __init__(self,data,limits,deadline):
  self.expected={};self.actual={};self.deadline=deadline
  total=0
  with zipfile.ZipFile(io.BytesIO(data)) as z:
   for entry in z.infolist():
    check_time(deadline)
    if entry.is_dir() or not entry.filename.endswith('.dex'):continue
    total+=entry.file_size
    if total>limits.decomp_bytes:raise codes.reject('REJECT-DECOMP-TOTAL')
    # Exact apktool2.12.1 output naming, including nonstandard/nested inputs.
    name=entry.filename;root='smali' if name=='classes.dex' else 'smali_'+name.split('.',1)[0]
    if root in self.expected:fail()  # decoder would overwrite an earlier DEX tree
    with z.open(entry) as f:raw=f.read(entry.file_size+1)
    if len(raw)!=entry.file_size:fail()
    self.expected[root]=DexMetadata(raw,deadline).summary()
  # Each DEX buffer has gone out of scope before the external decoder starts.
 def iter_lines(self,lines,relative_path):
  # The longest expected root handles nested/nonstandard DEX paths precisely.
  roots=[r for r in self.expected if relative_path.startswith(r+'/')]
  root=max(roots,key=len) if roots else None
  if root is None:fail()
  descriptor=None;methods=0;inside=False;annotation=0
  for raw in lines:
   t=raw.lstrip()
   if not t.startswith(('.class ','.method ','.end ','.annotation ','.subannotation ')):
    yield raw
    continue
   if t.startswith(('.annotation ','.subannotation ')):annotation+=1
   elif t.rstrip() in ('.end annotation','.end subannotation'):annotation=max(0,annotation-1)
   elif not annotation:
    if t.startswith('.class '):
     if descriptor is not None:fail()
     descriptor=t.rstrip().split()[-1]
    elif t.startswith('.method '):
     if inside:fail()
     inside=True;methods+=1
    elif t.rstrip()=='.end method':
     if not inside:fail()
     inside=False
   yield raw
  if descriptor is None or inside or annotation:fail()
  n,m,d=self.actual.get(root,(0,0,0))
  self.actual[root]=(n+1,m+methods,(d+fingerprint(descriptor,methods))%MOD)
 def verify(self):
  if any(self.actual.get(root,(0,0,0))!=want for root,want in self.expected.items()):fail()
  if set(self.actual)-set(self.expected):fail()
