// Actual Node HTTPS transport, explicitly not an MCP SDK result.
import https from 'node:https';
import fs from 'node:fs';
const args=Object.fromEntries(process.argv.slice(2).reduce((a,x,i,s)=>i%2?a:[...a,[x.replace(/^--/,''),s[i+1]]],[]));
const body=JSON.stringify({jsonrpc:'2.0',id:1,method:'server/discover',params:{_meta:{'io.modelcontextprotocol/protocolVersion':'2026-07-28','io.modelcontextprotocol/clientCapabilities':{}}}});
const row={kind:'node_https_transport; no SDK integration',versions:process.versions,url:args.url,application_complete:false};
await new Promise(resolve=>{
 const req=https.request(args.url,{method:'POST',ca:args.ca?fs.readFileSync(args.ca):undefined,rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3',agent:false,headers:{'Content-Type':'application/json','Accept':'application/json','MCP-Protocol-Version':'2026-07-28','MCP-Method':'server/discover','Content-Length':Buffer.byteLength(body)}},res=>{
  const s=res.socket;row.tls={version:s.getProtocol(),cipher:s.getCipher(),certificate_verified:s.authorized,authorization_error:s.authorizationError,alpn:s.alpnProtocol,session_reused:s.isSessionReused(),peer:s.remoteAddress,sni:s.servername};
  let data='';res.on('data',b=>data+=b);res.on('end',()=>{try{const p=JSON.parse(data);row.status=res.statusCode;row.application_complete=res.statusCode===200&&p.id===1&&p.result.supportedVersions.includes('2026-07-28');row.response=p;}catch(e){row.error=String(e);}resolve();});
 });
 req.setTimeout(8000,()=>req.destroy(new Error('timeout')));req.on('error',e=>{row.error=String(e);row.error_code=e.code;resolve();});req.end(body);
});
console.log(JSON.stringify(row));
