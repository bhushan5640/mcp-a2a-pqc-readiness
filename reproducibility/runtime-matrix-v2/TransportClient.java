import java.net.URI;
import java.net.http.*;
import java.security.*;
import java.security.cert.*;
import java.io.*;
import javax.net.ssl.*;
import java.time.Duration;
public class TransportClient {
 public static void main(String[] args) throws Exception {
  System.setProperty("jdk.httpclient.disableRetryConnect","true");
  String url="",ca="";boolean classical=false;
  for(int i=0;i<args.length;i++){if(args[i].equals("--url"))url=args[++i];else if(args[i].equals("--ca"))ca=args[++i];else if(args[i].equals("--classical-only"))classical=true;}
  if(classical)System.setProperty("jdk.tls.namedGroups","secp256r1");
  SSLContext ctx=SSLContext.getDefault();
  if(!ca.isEmpty()){KeyStore ks=KeyStore.getInstance(KeyStore.getDefaultType());ks.load(null,null);try(var f=new FileInputStream(ca)){ks.setCertificateEntry("owned",CertificateFactory.getInstance("X.509").generateCertificate(f));}TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(ks);ctx=SSLContext.getInstance("TLS");ctx.init(null,tm.getTrustManagers(),null);}
  StringBuilder out=new StringBuilder("{\"client\":\"jdk-http\",\"kind\":\"transport-only; no official SDK integration\",\"java\":"+q(System.getProperty("java.runtime.version"))+",\"vendor\":"+q(System.getProperty("java.vendor"))+",\"tls_provider\":"+q(ctx.getProvider().toString())+",\"url\":"+q(url)+",\"attempted_request_count\":1");
  try(var hc=HttpClient.newBuilder().sslContext(ctx).followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(8)).build()){
   var req=HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10)).header("Content-Type","application/json").header("Accept","application/json, text/event-stream").header("MCP-Protocol-Version","2026-07-28").header("MCP-Method","server/discover").POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}" )).build();
   var res=hc.send(req,HttpResponse.BodyHandlers.discarding());var s=res.sslSession().orElseThrow();out.append(",\"status\":"+res.statusCode()+",\"tls\":{\"version\":"+q(s.getProtocol())+",\"cipher\":"+q(s.getCipherSuite())+",\"certificate_verified\":true,\"session_reused\":null,\"alpn\":null,\"certificate_sha256\":"+q(java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getPeerCertificates()[0].getEncoded())))+"}");
  }catch(Exception e){out.append(",\"error\":"+q(e.toString()));}System.out.println(out+"}");
 }
 static String q(String s){return "\""+s.replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r","\\r")+"\"";}
}
