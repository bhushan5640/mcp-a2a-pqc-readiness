#!/usr/bin/env python3
"""Bounded owned private-PKI authentication matrix; never writes private keys to output."""
import argparse, hashlib, json, os, pathlib, platform, re, shutil, socket, subprocess, sys, tempfile, threading, time
ROOT=pathlib.Path(__file__).resolve().parents[2]
RUNTIME=ROOT/'reproducibility/runtime-matrix-v2'
PROFILES={'classical':('ec','ec','ec'),'mldsa-leaf':('ec','ec','ml'),'mldsa-issuer':('ec','ml','ec'),'mldsa-all':('ml','ml','ml')}
def run(args,**kw):
 env=dict(os.environ)
 # A caller's unrelated diagnostic settings must not create traffic-secret files.
 for name in ('SSLKEYLOGFILE','NODE_OPTIONS'):env.pop(name,None)
 return subprocess.run([str(x) for x in args],capture_output=True,text=True,timeout=kw.pop('timeout',30),env=env,**kw)
def checked(args):
 r=run(args)
 if r.returncode:raise RuntimeError(r.stderr)
 return r.stdout
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,obj):p.write_text(json.dumps(obj,indent=2,default=str)+'\n')
def rejection_reason(row):
 text=' '.join([str(row.get('error','')),str(row.get('first_transport_error','')),str(row.get('error_chain','')),str(row.get('error_code',''))])
 patterns={'hostname':r'hostname|IP address mismatch|IP SANs|No subject alternative names matching|ALTNAME_INVALID|altnames','untrusted':r'unknown authority|unable to get local issuer|unable to find valid certification path|PKIX path building','expired':r'certificate has expired|validity check failed|certificate_expired|CERT_HAS_EXPIRED'}
 return bool(re.search(patterns.get(row['case'],r'(?!)'),text,re.I))
def generate(op,tmp,out):
 def oss(*a):return checked([op,*a])
 caext=tmp/'ca.ext';caext.write_text('basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
 leafext=tmp/'leaf.ext';leafext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
 for role in ('root','intermediate','leaf'):
  for alg in ('ec','ml'):
   name=f'{role}-{alg}';key=tmp/(name+'.key');csr=tmp/(name+'.csr')
   oss('genpkey','-algorithm','EC' if alg=='ec' else 'ML-DSA-65',*(['-pkeyopt','ec_paramgen_curve:P-256'] if alg=='ec' else []),'-out',key)
   oss('req','-new','-key',key,'-out',csr,'-subj',f'/CN=Owned private PKI {role}' if role!='leaf' else '/CN=localhost')
   if role=='root':oss('req','-x509','-key',key,'-in',csr,'-out',tmp/(name+'.pem'),'-days','2','-set_serial','1','-addext','basicConstraints=critical,CA:TRUE,pathlen:1','-addext','keyUsage=critical,keyCertSign,cRLSign')
 profiles={};serial=10
 for name,(root,inter,leaf) in PROFILES.items():
  rootcert=tmp/f'root-{root}.pem';intercert=tmp/f'{name}-intermediate.pem';leafcert=tmp/f'{name}-leaf.pem';expired=tmp/f'{name}-expired.pem'
  serial+=1;oss('x509','-req','-in',tmp/f'intermediate-{inter}.csr','-CA',rootcert,'-CAkey',tmp/f'root-{root}.key','-set_serial',str(serial),'-days','2','-extfile',caext,'-out',intercert)
  serial+=1;oss('x509','-req','-in',tmp/f'leaf-{leaf}.csr','-CA',intercert,'-CAkey',tmp/f'intermediate-{inter}.key','-set_serial',str(serial),'-days','2','-extfile',leafext,'-out',leafcert)
  # Explicit historical validity, with a proper notBefore < notAfter interval.
  db=tmp/f'{name}.db';db.touch();sr=tmp/f'{name}.serial';sr.write_text('1000\n');conf=tmp/f'{name}.cnf'
  conf.write_text(f'[ca]\ndefault_ca=owned\n[owned]\ndatabase={db}\nserial={sr}\nnew_certs_dir={tmp}\ncertificate={intercert}\nprivate_key={tmp}/intermediate-{inter}.key\ndefault_md=default\npolicy=names\n[names]\ncommonName=supplied\n[leaf]\n'+leafext.read_text())
  oss('ca','-config',conf,'-batch','-notext','-startdate','20250101000000Z','-enddate','20250102000000Z','-extensions','leaf','-in',tmp/f'leaf-{leaf}.csr','-out',expired)
  dest=out/'certificates'/name;dest.mkdir(parents=True)
  fields={}
  for role,p in [('root',rootcert),('intermediate',intercert),('leaf',leafcert),('expired-leaf',expired)]:
   shutil.copyfile(p,dest/f'{role}.pem');der=dest/f'{role}.der';oss('x509','-in',p,'-outform','DER','-out',der)
   text=oss('x509','-in',p,'-noout','-text');(dest/f'{role}.txt').write_text(text)
   fields[role]={'sha256':digest(der),'der_bytes':der.stat().st_size,'spki_algorithm':re.search(r'Public Key Algorithm:\s*(.+)',text).group(1),'certificate_signature_algorithm':re.search(r'Signature Algorithm:\s*(.+)',text).group(1)}
  verify=run([op,'verify','-show_chain','-purpose','sslserver','-verify_hostname','localhost','-CAfile',rootcert,'-untrusted',intercert,leafcert])
  expiredcheck=run([op,'verify','-purpose','sslserver','-verify_hostname','localhost','-CAfile',rootcert,'-untrusted',intercert,expired])
  assert verify.returncode==0 and expiredcheck.returncode!=0
  profiles[name]=dict(root=rootcert,intermediate=intercert,leaf=leafcert,expired=expired,key=tmp/f'leaf-{leaf}.key')
  save(dest/'metadata.json',{'profile':name,'fields':fields,'chain_der_bytes':sum(fields[x]['der_bytes'] for x in ('leaf','intermediate')),'openssl_chain_check':verify.stdout+verify.stderr,'openssl_expired_check':expiredcheck.stdout+expiredcheck.stderr,'trust_anchor_self_signature_verification':'not inferred; trust anchors need not verify their self signature'})
 return profiles

def trace_summary(raw):
 # Provider trace is parsed locally, then discarded. No session secrets are requested.
 lines=raw.splitlines();keep=[]
 for line in lines:
  if re.search(r'(ServerHello|ClientHello|CertificateVerify|Certificate, Length|signature_algorithm|Signature Algorithm|NamedGroup:|Alert|alert|Length=|Level=|description=)',line):keep.append(line)
 groups=re.findall(r'ServerHello, Length=\d+(?:(?!EncryptedExtensions|ClientHello|ServerHello).)*?NamedGroup:\s*([^\n]+)',raw,re.S)
 return {'sanitized_trace_lines':keep,'certificate_verify_signature_algorithms':re.findall(r'CertificateVerify, Length=\d+\s+Signature Algorithm:\s*([^\n]+)',raw),'selected_serverhello_key_exchange':groups,'handshake_message_bytes':[{ 'type':n,'body_bytes':int(z)} for n,z in re.findall(r'\b(ClientHello|ServerHello|EncryptedExtensions|Certificate|CertificateVerify|Finished), Length=(\d+)',raw)],'raw_trace_bytes':len(raw.encode())}

def clientcmd(a,url,ca):
 if a.client=='python-sdk':cmd=[a.python,str(a.python_script),'--client','mcp']
 elif a.client=='go-sdk':cmd=[a.go_binary]
 elif a.client=='node-transport':cmd=[a.node,str(ROOT/'reproducibility/private-pki-lab/node_transport.mjs')]
 elif a.client=='jdk-transport':cmd=[a.java,str(ROOT/'reproducibility/private-pki-lab/TransportClient.java')]
 cmd+=['--url',url]
 if ca:cmd+=['--ca',str(ca)]
 return cmd

def fixture(a,tmp,profile,name,negative):
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 trace=tmp/'provider-trace';errors=tmp/'server-errors';obs={};cert=profile['expired'] if negative=='expired' else profile['leaf']
 cmd=[a.openssl,'s_server','-accept',f'127.0.0.1:{port}','-cert',str(cert),'-cert_chain',str(profile['intermediate']),'-key',str(profile['key']),'-tls1_3','-groups','X25519','-num_tickets','0','-naccept','1','-quiet','-ign_eof','-trace','-msgfile',str(trace)]
 with errors.open('w') as err:
  server=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err)
  def respond():
   try:
    line=server.stdout.readline().decode().strip();headers={}
    while True:
     h=server.stdout.readline().decode()
     if h in ('\r\n','\n',''):break
     k,v=h.split(':',1);headers[k.lower()]=v.strip()
    raw=server.stdout.read(int(headers.get('content-length','0')));body=json.loads(raw)
    obs.update(request_line=line,headers=headers,body=body)
    assert line=='POST /mcp HTTP/1.1' and headers['mcp-protocol-version']=='2026-07-28' and headers.get('mcp-method')=='server/discover'
    assert body['jsonrpc']=='2.0' and body['method']=='server/discover' and body['params']['_meta']['io.modelcontextprotocol/protocolVersion']=='2026-07-28'
    obs['request_valid']=True
    response={'jsonrpc':'2.0','id':body['id'],'result':{'supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':0,'cacheScope':'private'}}
    data=json.dumps(response).encode();server.stdin.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: '+str(len(data)).encode()+b'\r\nConnection: close\r\n\r\n'+data);server.stdin.flush()
   except BaseException as e:obs['fixture_error']=str(e)
  thread=threading.Thread(target=respond,daemon=True);thread.start();time.sleep(.12)
  host='127.0.0.1' if negative=='hostname' else 'localhost'
  try:r=run(clientcmd(a,f'https://{host}:{port}/mcp',None if negative=='untrusted' else profile['root']),timeout=18)
  finally:
   try:server.wait(timeout=2)
   except subprocess.TimeoutExpired:server.terminate();server.wait(timeout=5);obs['provider_trace_may_be_truncated']=True
   thread.join(timeout=1)
 try:row=json.loads(r.stdout)
 except Exception:row={'error':'invalid client JSON','stdout':r.stdout}
 row.update(profile=name,case=negative or 'positive',exit_code=r.returncode,client_stderr=r.stderr,fixture=obs,server_errors=errors.read_text(),provider_trace=trace_summary(trace.read_text() if trace.exists() else ''),fixed_key_exchange='X25519',fresh_process=True,tls_profile='TLS1.3 only; X25519 only; no tickets; server chain leaf+intermediate')
 if negative:
  row['negative_rejection_reason_matched']=rejection_reason(row)
  row['control_pass']=not row.get('tls') and not obs.get('request_valid') and not row.get('application_complete') and bool(row.get('error')) and row['negative_rejection_reason_matched']
 else:row['control_pass']=bool(row.get('tls',{}).get('certificate_verified')) and bool(obs.get('request_valid')) and bool(row.get('application_complete')) and row['provider_trace']['selected_serverhello_key_exchange']==['ecdh_x25519 (29)'] and len(row['provider_trace']['certificate_verify_signature_algorithms'])==1 and not obs.get('provider_trace_may_be_truncated')
 text=row.get('error','')+' '+row['server_errors']+' '+row.get('client_stderr','')
 row['failure_classification']='success' if row['control_pass'] and not negative else 'negative_control_rejection' if negative and row['control_pass'] else 'unsupported_algorithm_or_signature_negotiation' if re.search(r'(unsupported|no suitable signature|unknown certificate|unknown.*algorithm|wrong signature type|unsuitable signature|algorithm constraints|signature algorithm)',text,re.I) else 'certificate_validation_or_transport_failure' if row.get('error') else 'observation_or_application_failure'
 return row

def main():
 p=argparse.ArgumentParser();p.add_argument('--client',choices=['python-sdk','go-sdk','node-transport','jdk-transport'],required=True);p.add_argument('--row',required=True);p.add_argument('--openssl',required=True);p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--python',default=sys.executable);p.add_argument('--node',default='node');p.add_argument('--java',default='java');p.add_argument('--go-binary');a=p.parse_args()
 a.output.mkdir(parents=True,exist_ok=False);op=pathlib.Path(shutil.which(a.openssl) or a.openssl).resolve();a.openssl=str(op)
 if not checked([op,'version']).startswith('OpenSSL 3.5.7 '):raise RuntimeError('fixture generator must be pinned OpenSSL3.5.7')
 metadata={'timestamp':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'row':a.row,'client':a.client,'platform':platform.platform(),'os_release':pathlib.Path('/etc/os-release').read_text(),'openssl_binary_sha256':digest(op),'openssl_generator':checked([op,'version','-a']),'github_sha':os.getenv('GITHUB_SHA'),'github_run_id':os.getenv('GITHUB_RUN_ID'),'image':os.getenv('MATRIX_IMAGE'),'source_sha256':{str(f.relative_to(ROOT)):digest(f) for folder in ('reproducibility/private-pki-lab','reproducibility/runtime-matrix-v2') for f in (ROOT/folder).iterdir() if f.is_file()},'scope':'owned local private PKI; no public-WebPKI inference','key_policy':'ephemeral temporary directory; keys, CSRs, raw provider trace excluded from artifacts; no key logs','chrome150':{'status':'not_measured','reason':'No known installed Chrome150 headless configuration with supported private trust in bounded run'},'mtls':{'status':'not_measured','reason':'bounded server-authentication experiment'}}
 metadata['openssl_providers']=checked([op,'list','-providers','-verbose'])
 save(a.output/'metadata.json',metadata);rows=[]
 with tempfile.TemporaryDirectory(prefix='owned-private-pki-') as d:
  tmp=pathlib.Path(d)
  # Snapshot shared clients so a concurrent worker's edit/rebuild cannot mix a run.
  a.python_script=tmp/'python_client.py';shutil.copyfile(RUNTIME/'python_client.py',a.python_script)
  metadata['python_client_snapshot_sha256']=digest(a.python_script)
  executable={'python-sdk':a.python,'go-sdk':a.go_binary,'node-transport':a.node,'jdk-transport':a.java}[a.client]
  executable=pathlib.Path(shutil.which(executable) or executable).resolve();metadata['client_executable']={'path':str(executable),'sha256':digest(executable)}
  if a.client=='go-sdk':
   target=tmp/'go-client';shutil.copy2(executable,target);a.go_binary=str(target)
  save(a.output/'metadata.json',metadata)
  profiles=generate(a.openssl,tmp,a.output)
  for name,profile in profiles.items():
   positive=fixture(a,tmp,profile,name,None);positive['negative_controls_status']='measured' if name=='classical' or positive['control_pass'] else 'not_measured; positive certificate authentication failed';rows.append(positive);save(a.output/'results.json',rows)
   # Classical validation gates every client; ML validation controls run when its positive works.
   if name=='classical' or positive['control_pass']:
    for negative in ('hostname','untrusted','expired'):
     rows.append(fixture(a,tmp,profile,name,negative));save(a.output/'results.json',rows)
  gate=all(r['control_pass'] for r in rows if r['profile']=='classical')
  metadata['classical_control_gate_pass']=gate
 metadata['ephemeral_key_directory_removed']=not pathlib.Path(d).exists();save(a.output/'metadata.json',metadata)
 if not gate:raise SystemExit('classical client control gate failed; ML authentication result not interpretable')
if __name__=='__main__':main()
