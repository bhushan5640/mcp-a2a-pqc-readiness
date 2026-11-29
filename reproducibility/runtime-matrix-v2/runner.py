#!/usr/bin/env python3
"""Owned controls gate bounded public SDK/TLS measurements on a clean runner."""
import argparse, hashlib, ipaddress, json, os, pathlib, platform, socket, subprocess, sys, tempfile, threading, time
ROOT=pathlib.Path(__file__).resolve().parents[2]
CLIENTS=ROOT/'reproducibility/runtime-matrix-v2'
HRR='cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c'
from urllib.parse import urlsplit
GROUPS={23:'secp256r1',29:'X25519',4588:'X25519MLKEM768',4587:'SecP256r1MLKEM768',4589:'SecP384r1MLKEM1024'}
def command(args,**kw):return subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=kw.pop('timeout',30),**kw)
def selected(text):
    rows=[]
    for line in text.splitlines():
        f=line.split('|')
        if len(f)==9:
            stream,src,dst,random,group,session,alpn,src6,dst6=f
            src=src or src6;dst=dst or dst6
        elif len(f)==7:stream,src,dst,random,group,session,alpn=f
        else:continue
        if random.replace(':','').lower()==HRR:continue
        # Only one final ServerHello per fresh connection is admissible.
        try:code=int(group.split(',')[0],0)
        except ValueError:continue
        rows.append(dict(tcp_stream=stream,server_ip=src,client_ip=dst,group_code=code,group=GROUPS.get(code,str(code)),evidence='final ServerHello key_share',server_random=random))
    return rows

def matching_clienthellos(clienthello_text,url):
    target=urlsplit(url);matched=[]
    for line in clienthello_text.splitlines():
        parts=line.split('|')
        if len(parts)!=6:continue
        stream,ip4,ip6,sni,alpn,port=parts
        remote=ip4 or ip6
        try:ip_literal=ipaddress.ip_address(target.hostname)
        except ValueError:ip_literal=None
        if port!=str(target.port or 443):continue
        if (ip_literal and remote==str(ip_literal) and not sni) or sni.lower()==target.hostname.lower():
            matched.append(dict(tcp_stream=stream,server_ip=remote,sni=sni or None,server_port=int(port)))
    return matched

def attribute_selected(server_rows, clienthello_text, url):
    matched=[]
    for hello in matching_clienthellos(clienthello_text,url):
        matched.extend({**r,'matched_sni':hello['sni'],'matched_server_port':hello['server_port']} for r in server_rows if r['tcp_stream']==hello['tcp_stream'] and r['server_ip']==hello['server_ip'])
    # HRR sends another ClientHello on the same stream; it must not duplicate the final selection.
    return list({(r['tcp_stream'],r['server_random']):r for r in matched}.values())

def flow_observations(text):
    rows=[]
    for line in text.splitlines():
        p=line.split('|')
        if len(p)==4:rows.append(dict(tcp_stream=p[0],server_ip=p[1] or p[2],server_port=int(p[3])))
    return list({r['tcp_stream']:r for r in rows}.values())

def enforce_measurement_gate(row,peer=None,port=None):
    flows=[f for f in row.get('tcp_attempts',[]) if (not peer or f['server_ip']==peer) and (not port or f['server_port']==port)]
    valid=row.get('capture_lossless') is True and len(flows)==1
    row['measurement_valid']=valid
    row['measurement_issue']=None if valid else 'capture_loss_or_missing_or_multiple_or_missing_TCP_attempts'
    streams={f['tcp_stream'] for f in flows}
    matched=[g for g in row.get('selected_groups',[]) if g['tcp_stream'] in streams and (not peer or g['server_ip']==peer)]
    row['selected_groups']=matched
    complete=bool(row.get('tls',{}).get('certificate_verified'))
    row['negotiated_group']=matched[0]['group'] if valid and len(matched)==1 and complete else None
    row['outcome']='verified_tls_complete' if valid and complete else 'unknown_measurement' if not valid else 'observed_client_transport_failure'
    return row

def pin_host(host,chosen):
    # Dedicated disposable measurement container; keep original URL, SNI and Host.
    p=pathlib.Path('/etc/hosts');lines=[]
    for line in p.read_text().splitlines():
        fields=line.split()
        if fields and not line.lstrip().startswith('#') and host in fields[1:]:
            fields=[fields[0]]+[x for x in fields[1:] if x!=host]
            if len(fields)>1:lines.append(' '.join(fields))
        else:lines.append(line)
    p.write_text(chosen+' '+host+'\n'+'\n'.join(lines)+'\n')
    actual={x[4][0] for x in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)}
    if actual!={chosen}:raise RuntimeError('IP pin verification failed')

def capture(cmd,out,name):
    pcap=out/(name+'.pcap');trace=out/(name+'.serverhello.tsv')
    with (out/(name+'.tcpdump.txt')).open('w') as log:
        tcp=subprocess.Popen(['tcpdump','--immediate-mode','-B','8192','-i','any','-U','-s','0','-w',str(pcap),'tcp'],stdout=log,stderr=log)
        time.sleep(.25)
        if tcp.poll() is not None:raise RuntimeError('tcpdump did not start')
        try:r=command(cmd,timeout=16)
        finally:
            time.sleep(.2)
            tcp.terminate();tcp.wait(timeout=5)
    fields=['tcp.stream','ip.src','ip.dst','tls.handshake.random','tls.handshake.extensions_key_share_group','tls.handshake.session_id','tls.handshake.extensions_alpn_str','ipv6.src','ipv6.dst']
    tsh=command(['tshark','-r',str(pcap),'-Y','tls.handshake.type == 2','-T','fields','-E','separator=|']+[x for f in fields for x in ['-e',f]])
    trace.write_text(tsh.stdout)
    hello_fields=['tcp.stream','ip.dst','ipv6.dst','tls.handshake.extensions_server_name','tls.handshake.extensions_alpn_str','tcp.dstport']
    hello_info=command(['tshark','-r',str(pcap),'-Y','tls.handshake.type == 1','-T','fields','-E','separator=|']+[x for f in hello_fields for x in ['-e',f]])
    (out/(name+'.clienthello.tsv')).write_text(hello_info.stdout)
    if hello_info.returncode:raise RuntimeError('ClientHello diagnostics decode failed')
    syn=command(['tshark','-r',str(pcap),'-Y','tcp.flags.syn == 1 && tcp.flags.ack == 0','-T','fields','-E','separator=|','-e','tcp.stream','-e','ip.dst','-e','ipv6.dst','-e','tcp.dstport'])
    if syn.returncode:raise RuntimeError('TCP attempt decode failed')
    (out/(name+'.tcp-attempts.tsv')).write_text(syn.stdout)
    if tsh.returncode:raise RuntimeError('tshark decode failed: '+tsh.stderr)
    try:row=json.loads(r.stdout)
    except Exception:row=dict(error='client output invalid',stdout=r.stdout[-2000:],stderr=r.stderr[-2000:])
    url=cmd[cmd.index('--url')+1]
    matched=attribute_selected(selected(tsh.stdout),hello_info.stdout,url)
    row.update(exit_code=r.returncode,selected_groups=matched,fresh_process=True,tshark_stderr=tsh.stderr,
        client_stderr=r.stderr[-3000:],clienthello_diagnostics=hello_info.stdout,wire_selection_is_not_handshake_completion=True,tcp_attempts=flow_observations(syn.stdout),target_clienthellos=matching_clienthellos(hello_info.stdout,url))
    # Handshake-filtered frames can include coalesced encrypted records. No traffic secrets are captured.
    import re
    capture_log=(out/(name+'.tcpdump.txt')).read_text()
    dropped=re.search(r'(\d+) packets dropped by kernel',capture_log)
    row['capture_packet_drops']=int(dropped[1]) if dropped else None
    row['capture_lossless']=bool(dropped and dropped[1]=='0')
    complete=bool(row.get('tls',{}).get('certificate_verified'))
    row['negotiated_group']=matched[0]['group'] if len(matched)==1 and row['capture_lossless'] and complete else None
    row['group_claim_gate']='lossless, target-attributed final ServerHello plus verified client TLS completion'
    hello=out/(name+'.handshakes.pcapng')
    clean=command(['tshark','-r',str(pcap),'-Y','tls.handshake.type == 1 || tls.handshake.type == 2','-w',str(hello)])
    if clean.returncode:raise RuntimeError('handshake minimization failed')
    pcap.unlink()
    return row

def makecmd(a,url,ca=None,classical=False):
    if a.row.startswith('python'):cmd=[sys.executable,str(CLIENTS/'python_client.py'),'--client',a.client]
    elif a.row.startswith('go'):cmd=[str(a.go_binary)]
    else:cmd=['java',str(CLIENTS/'TransportClient.java')]
    cmd+=['--url',url]
    if ca:cmd+=['--ca',str(ca)]
    if classical:cmd+=['--classical-only']
    return cmd

def fixture(a,out,tmp,name,groups,negative=None):
    cert=tmp/'cert.pem';key=tmp/'key.pem'
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    server=subprocess.Popen([a.openssl,'s_server','-accept',f'127.0.0.1:{port}','-cert',str(cert),'-key',str(key),'-tls1_3','-groups',groups,'-quiet','-ign_eof'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    observed={}
    def respond():
        try:
            first=server.stdout.readline().decode().strip();headers={}
            while True:
                line=server.stdout.readline().decode()
                if line in ('\r\n','\n',''):break
                k,v=line.split(':',1);headers[k.lower()]=v.strip()
            n=int(headers.get('content-length','0'));raw=server.stdout.read(n)
            observed.update(first_line=first,headers={k:v for k,v in headers.items() if k in ('mcp-protocol-version','mcp-method','host')},body=json.loads(raw) if raw else None)
            method,path,_=first.split(' ',2)
            if a.client=='a2a':
                assert method=='GET' and path=='/.well-known/agent-card.json'
                body={'name':'owned-fixture','description':'Owned TLS fixture','version':'1.0','supportedInterfaces':[{'url':'https://localhost','protocolBinding':'JSONRPC','protocolVersion':'1.0'}],'capabilities':{},'skills':[],'defaultInputModes':['text/plain'],'defaultOutputModes':['text/plain']}
            else:
                body=observed['body'];assert method=='POST' and path=='/mcp' and body['method']=='server/discover'
                assert headers['mcp-protocol-version']=='2026-07-28'
                assert body['params']['_meta']['io.modelcontextprotocol/protocolVersion']=='2026-07-28'
                body={'jsonrpc':'2.0','id':body['id'],'result':{'supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':0,'cacheScope':'private'}}
            observed['request_valid']=True
            data=json.dumps(body).encode();server.stdin.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: '+str(len(data)).encode()+b'\r\nConnection: close\r\n\r\n'+data);server.stdin.flush()
        except BaseException as e:observed['fixture_error']=str(e)
    thread=threading.Thread(target=respond,daemon=True);thread.start();time.sleep(.15)
    host='127.0.0.1' if negative=='hostname' else 'localhost'
    suffix='/.well-known/agent-card.json' if a.client=='a2a' else '/mcp'
    try:row=capture(makecmd(a,f'https://{host}:{port}{suffix}',None if negative=='untrusted' else cert,negative=='group'),out,name)
    finally:
        server.terminate();server.wait(timeout=5);thread.join(timeout=2)
        rowserver=server.stderr.read().decode(errors='replace')[-3000:]
    row.update(control=name,server_groups=groups,fixture_request=observed,server_stderr=rowserver)
    tls=bool(row.get('tls'));valid=bool(observed.get('request_valid'))
    if negative:
        errors=' '.join(row.get('error_chain',[])+[row.get('error','')]).lower()
        cause=('certificate' in errors or 'pkix' in errors or 'subject alternative' in errors) if negative in ('hostname','untrusted') else ('handshake' in errors or 'key share' in errors)
        row['control_pass']=row.get('capture_lossless',False) and bool(row.get('target_clienthellos')) and not tls and not valid and not row.get('application_complete',False) and cause
    else:
        allowed={23} if name=='p256' else {29} if name=='classical' else {4588} if name=='hybrid' else {4587} if name=='p256-hybrid' else {23,29,4587,4588}
        row['control_pass']=row.get('capture_lossless',False) and tls and valid and (a.row=='jdk' or row.get('application_complete') is True) and len(row['selected_groups'])==1 and row['selected_groups'][0]['group_code'] in allowed
    rejection=row.get('capture_lossless',False) and bool(row.get('target_clienthellos')) and 'no suitable key share' in rowserver.lower()
    row['outcome']='expected_certificate_rejection' if negative in ('hostname','untrusted') and row['control_pass'] else 'observed_profile_rejection' if rejection else 'owned_protocol_exchange_complete' if row['control_pass'] and not negative else 'unknown'
    return row

def main():
    p=argparse.ArgumentParser();p.add_argument('--row',required=True);p.add_argument('--client',choices=['mcp','a2a'],default='mcp');p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--openssl',required=True);p.add_argument('--go-binary',type=pathlib.Path);p.add_argument('--public',action='store_true',help='explicitly dispatch the bounded public cohort after owned controls pass');a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    proxy=['HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy']
    if a.public and any(os.getenv(k) for k in proxy):raise RuntimeError('public measurement invalid: proxy environment')
    meta=dict(timestamp=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),row=a.row,client=a.client,platform=platform.platform(),os_release=pathlib.Path('/etc/os-release').read_text(),github_sha=os.getenv('GITHUB_SHA'),github_run_id=os.getenv('GITHUB_RUN_ID'),image=os.getenv('MATRIX_IMAGE'),fips_mode=os.getenv('GODEBUG'),source_sha256={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in pathlib.Path(__file__).parent.iterdir() if f.is_file()})
    for k,c in [('openssl',[a.openssl,'version','-a']),('packages',['dpkg-query','-W']),('tshark',['tshark','--version'])]:
        r=command(c);meta[k]=r.stdout+r.stderr
    meta['fixture_available_groups']=command([a.openssl,'list','-tls-groups','-tls1_3']).stdout
    (a.output/'metadata.json').write_text(json.dumps(meta,indent=2))
    with tempfile.TemporaryDirectory() as d:
        tmp=pathlib.Path(d);r=command([a.openssl,'req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(tmp/'key.pem'),'-out',str(tmp/'cert.pem'),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'])
        if r.returncode:raise RuntimeError(r.stderr)
        rows=[]
        cases=[('p256','P-256',None),('classical','X25519',None),('hybrid','X25519MLKEM768',None),('p256-hybrid','SecP256r1MLKEM768',None),('both','X25519MLKEM768:SecP256r1MLKEM768:P-256:X25519',None),('wrong-hostname','P-256','hostname'),('untrusted','P-256','untrusted'),('no-overlap','X25519MLKEM768','group')]
        for name,groups,negative in cases:
            row=fixture(a,a.output,tmp,name,groups,negative);rows.append(row)
            (a.output/'controls.json').write_text(json.dumps(rows,indent=2))
        # Support in classical/hybrid fixtures is the subject, not the observer gate.
        required={'p256','both','wrong-hostname','untrusted','no-overlap'}
        if not all(r['control_pass'] for r in rows if r['control'] in required):raise RuntimeError('owned control failure: public blocked')
    if not a.public or a.row=='go-fips-only':return
    config=json.loads((CLIENTS/'cohort.json').read_text());(a.output/'cohort.json').write_text(json.dumps(config,indent=2))
    entries=config['a2a_cohort'] if a.client=='a2a' else config['mcp_cohort']
    for entry in entries:
        host=entry['hostname'];addresses=sorted({x[4][0] for x in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)})
        if not addresses or any(not ipaddress.ip_address(x).is_global for x in addresses):raise RuntimeError('nonpublic DNS')
        url=entry['url']
        chosen=next((x for x in addresses if ipaddress.ip_address(x).version==4),addresses[0]);pin_host(host,chosen)
        row=capture(makecmd(a,url),a.output,host);row.update(source=entry,dns_addresses=addresses,scope='three previously observed signed-card URLs' if a.client=='a2a' else 'purposive same-ten-MCP-authority pilot',request_budget=1,pinned_ip=chosen,dns_policy='validated single IP pinned via /etc/hosts; original URL/SNI/Host and trust preserved')
        enforce_measurement_gate(row,chosen,urlsplit(url).port or 443)
        with (a.output/'results.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
        if not row['measurement_valid']:raise RuntimeError('invalid public capture/attempt count: remaining panel blocked')
if __name__=='__main__':main()
