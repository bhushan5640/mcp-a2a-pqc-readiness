#!/usr/bin/env python3
"""One actual SDK request, with transport guard before every outbound request."""
import argparse, asyncio, hashlib, importlib.metadata as md, json, os, platform, ssl, sys, pathlib
from urllib.parse import urlsplit
import anyio

async def run(a):
    row = dict(client=a.client, kind='actual_sdk_request', url=a.url, requests=[], responses=[],
               python=platform.python_version(), openssl=ssl.OPENSSL_VERSION,
               sdk={p:md.version(p) for p in ('mcp','mcp-types','a2a-sdk','httpx','httpx2')},
               executable=sys.executable,executable_sha256=hashlib.sha256(pathlib.Path(sys.executable).resolve().read_bytes()).hexdigest(),
               ssl_module=getattr(sys.modules['_ssl'],'__file__','builtin'),ssl_module_sha256=hashlib.sha256(pathlib.Path(sys.modules['_ssl'].__file__).read_bytes()).hexdigest() if getattr(sys.modules['_ssl'],'__file__',None) else None,
               default_verify_paths=str(ssl.get_default_verify_paths()),
               tls_policy='runtime defaults' if not a.classical_only else 'explicit P256 negative-control policy')
    ctx=ssl.create_default_context(cafile=a.ca or None)
    ctx.keylog_filename=None
    if a.classical_only: ctx.set_ecdh_curve('prime256v1')
    async def request(req):
        if row['requests']: raise RuntimeError('request_budget_exhausted; fallback/redirect suppressed')
        expected='POST' if a.client=='mcp' else 'GET'
        if req.method!=expected or str(req.url)!=a.url: raise RuntimeError('request_scope')
        body=json.loads(req.content) if req.content else None
        if a.client=='mcp' and (body.get('method')!='server/discover' or req.headers.get('mcp-protocol-version')!='2026-07-28'): raise RuntimeError('protocol_scope')
        row['requests'].append(dict(method=req.method,url=str(req.url),body=body,
            protocol_header=req.headers.get('mcp-protocol-version'),method_header=req.headers.get('mcp-method')))
    async def response(res):
        stream=res.extensions.get('network_stream'); s=stream.get_extra_info('ssl_object') if stream else None
        peer=stream.get_extra_info('server_addr') if stream else None
        row['responses'].append(dict(status=res.status_code,content_type=res.headers.get('content-type')))
        if s:
            row['tls']=dict(version=s.version(),cipher=s.cipher(),alpn=s.selected_alpn_protocol(),
                session_reused=s.session_reused,peer=peer,sni=urlsplit(a.url).hostname,group_api_available=hasattr(s,'group'),group_api=s.group() if hasattr(s,'group') else None,certificate_sha256=hashlib.sha256(s.getpeercert(True)).hexdigest(),certificate_verified=True)
    try:
        with anyio.fail_after(10):
            if a.client=='mcp':
                import httpx2
                from mcp.client.session import ClientSession
                from mcp.client.streamable_http import streamable_http_client
                async with httpx2.AsyncClient(verify=ctx,trust_env=False,follow_redirects=False,timeout=8,
                        event_hooks={'request':[request],'response':[response]}) as client:
                    async with streamable_http_client(a.url,http_client=client,terminate_on_close=False) as streams:
                        async with ClientSession(*streams) as session:
                            result=await session.send_discover('2026-07-28')
                            row['protocol_result']=result
                            row['application_complete']=True
            else:
                import httpx
                from a2a.client.card_resolver import A2ACardResolver
                u=urlsplit(a.url)
                async with httpx.AsyncClient(verify=ctx,trust_env=False,follow_redirects=False,timeout=8,
                        event_hooks={'request':[request],'response':[response]}) as client:
                    result=await A2ACardResolver(client,f'{u.scheme}://{u.netloc}',u.path).get_agent_card()
                    row['application_complete']=True
                    row['parsed_card_name']=result.name
    except BaseException as e:
        row['error']=str(e)[:1500]
        def flatten(e):
            children=getattr(e,'exceptions',[])
            return [str(e)]+[v for c in children for v in flatten(c)]
        row['error_chain']=flatten(e)
        row['error_type']=type(e).__name__
        row['application_complete']=False
    return row

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--client',choices=['mcp','a2a'],required=True);p.add_argument('--url',required=True);p.add_argument('--ca');p.add_argument('--classical-only',action='store_true');a=p.parse_args()
    print(json.dumps(asyncio.run(run(a)),default=str))
