"""Fail-closed publication of candidate catalog. Never executes installers."""
import base64, datetime as dt, hashlib, json, os, pathlib, re, subprocess, tempfile, urllib.request, urllib.parse
ROOT=pathlib.Path(__file__).resolve().parents[1]
MAX=200_000_000
OWNER='n2llaboratoir-sketch'
def run(*args,timeout=420):
    p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if p.returncode: raise RuntimeError(f'{args[0]}: exit {p.returncode}: {(p.stdout+p.stderr)[-1500:]}')
    return p.stdout+p.stderr

def allowed(u):
    p=urllib.parse.urlsplit(u)
    return p.scheme=='https' and p.netloc=='github.com' and bool(re.fullmatch(r'/'+OWNER+r'/[A-Za-z0-9_.-]+/releases/download/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',p.path)) and not p.query and not p.fragment
class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        p=urllib.parse.urlsplit(newurl)
        if p.scheme!='https' or p.netloc not in ('release-assets.githubusercontent.com','objects.githubusercontent.com','github.com'): raise ValueError('Redirect refused')
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def download(url,path):
    if not allowed(url):raise ValueError('URL source refused')
    h=hashlib.sha256(); size=0
    with urllib.request.build_opener(Redirect()).open(url,timeout=30) as f,path.open('wb') as out:
        while b:=f.read(65536):
            size+=len(b)
            if size>MAX:raise ValueError('File too large')
            h.update(b);out.write(b)
    if not size:raise ValueError('Empty file')
    return h.hexdigest(),size

def scan(path):
    output=run('clamscan','--official-db-only=yes','--fail-if-cvd-older-than=7','--alert-exceeds-max=yes','--alert-encrypted=yes','--alert-broken=yes','--max-filesize=200M','--max-scansize=800M','--max-scantime=300000',str(path))
    if not re.search(r'Scanned files:\s+1\b',output) or not re.search(r'Infected files:\s+0\b',output) or re.search(r'(^|\n)(WARNING|ERROR|LibClamAV (Warning|Error))',output,re.I):raise ValueError('Incomplete scan')
    return run('clamscan','--version').strip()
def apk_identity(path):
    sig=run('apksigner','verify','--verbose','--print-certs',str(path))
    certs=re.findall(r'Signer #\d+ certificate SHA-256 digest: ([a-fA-F0-9]{64})',sig)
    if len(certs)!=1:raise ValueError('Exactly one APK signer required')
    badging=run('aapt','dump','badging',str(path))
    m=re.search(r"^package: name='([A-Za-z0-9_.]+)' versionCode='(\d+)'",badging,re.M)
    target=re.search(r"^targetSdkVersion:'(\d+)'",badging,re.M)
    if not m or not target or 'split=' in badging.splitlines()[0]:raise ValueError('Unsupported APK')
    return {'packageName':m[1],'versionCode':int(m[2]),'targetSdk':int(target[1]),'certSha256':certs[0].lower()}
def main():
    candidate=json.loads((ROOT/'security/candidate.json').read_text(encoding='utf-8')); apps=candidate['apps']; assert len(apps)<=500
    public=ROOT/'security/public.pem'; output=ROOT/'docs/catalog-v7.json'
    with tempfile.TemporaryDirectory() as t:
        t=pathlib.Path(t); payload=t/'payload'; signature=t/'signature'; pins={}; sequence=0
        if output.exists():
            old=json.loads(output.read_text());payload.write_bytes(base64.b64decode(old['payload'],validate=True));signature.write_bytes(base64.b64decode(old['signature'],validate=True));run('openssl','dgst','-sha256','-verify',str(public),'-signature',str(signature),str(payload)); previous=json.loads(payload.read_bytes());pins=previous.get('pins',{});sequence=previous['sequence']
        result=[]; ids=set(); now=int(dt.datetime.now(dt.timezone.utc).timestamp())
        for original in apps:
            a={k:original[k] for k in ('id','name','os','cat','version','desc','logo','screens','color','assetUrl','sha256') if k in original}; id=a['id']
            if not re.fullmatch(r'[a-z0-9-]{1,80}',id) or id in ids:raise ValueError('Invalid or duplicate ID')
            ids.add(id);a.update(installEnabled=False,security={'status':'blocked'});a.pop('packageName',None)
            try:
                if a['os']!='Android':raise ValueError('Windows validation not implemented')
                if not re.fullmatch('[a-f0-9]{64}',a['sha256']):raise ValueError('Missing expected digest')
                file=t/'sample.apk'; digest,size=download(a['assetUrl'],file)
                if digest!=a['sha256']:raise ValueError('Digest mismatch')
                identity=apk_identity(file); previous=pins.get(id)
                if previous and (identity['packageName']!=previous['packageName'] or identity['certSha256']!=previous['certSha256'] or identity['versionCode']<previous['versionCode'] or (identity['versionCode']==previous['versionCode'] and digest!=previous['sha256'])):raise ValueError('Identity/version changed unexpectedly')
                if any(k!=id and v['packageName']==identity['packageName'] for k,v in pins.items()):raise ValueError('Duplicate package identity')
                engine=scan(file);pins[id]={**identity,'sha256':digest};a.update(identity, sizeBytes=size,size=f'{size/1e6:.2f} Mo',installEnabled=True,security={'status':'no_detection','engine':engine,'scannedAt':now,'sha256':digest})
            except Exception as e: print(f'{id}: BLOCKED: {e}',flush=True);a['security']={'status':'blocked'}
            result.append(a)
        payload.write_bytes(json.dumps({'schemaVersion':1,'sequence':sequence+1,'issuedAt':now,'expiresAt':now+7*86400,'apps':result,'pins':pins},ensure_ascii=False,separators=(',',':')).encode()); assert payload.stat().st_size<10_000_000; (ROOT/'security/validated-payload.json').write_bytes(payload.read_bytes())
if __name__=='__main__':main()
