import java.net.URI;
import java.net.http.*;
import java.security.*;
import java.security.cert.*;
import java.io.*;
import javax.net.ssl.*;
import java.time.Duration;
// JDK HttpClient transport diagnostic; no SDK integration is claimed.
public class TransportClient {
 public static void main(String[] args) throws Exception {
  String url="",ca="";for(int i=0;i<args.length;i++){if(args[i].equals("--url"))url=args[++i];else if(args[i].equals("--ca"))ca=args[++i];}
  StringBuilder out=new StringBuilder("{\"kind\":\"jdk-http-transport; no SDK integration\",\"java\":"+q(System.getProperty("java.runtime.version"))+",\"vendor\":"+q(System.getProperty("java.vendor"))+",\"url\":"+q(url));
  try {
   SSLContext ctx=SSLContext.getDefault();
   if(!ca.isEmpty()){KeyStore ks=KeyStore.getInstance(KeyStore.getDefaultType());ks.load(null,null);try(var f=new FileInputStream(ca)){ks.setCertificateEntry("owned",CertificateFactory.getInstance("X.509").generateCertificate(f));}TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(ks);ctx=SSLContext.getInstance("TLS");ctx.init(null,tm.getTrustManagers(),null);}
   out.append(",\"tls_provider\":"+q(ctx.getProvider().toString()));
   HttpClient hc=HttpClient.newBuilder().sslContext(ctx).followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(8)).build();
   var req=HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(10)).header("Content-Type","application/json").header("Accept","application/json").header("MCP-Protocol-Version","2026-07-28").header("MCP-Method","server/discover").POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}" )).build();
   var res=hc.send(req,HttpResponse.BodyHandlers.ofString());var s=res.sslSession().orElseThrow();boolean app=res.statusCode()==200&&res.body().contains("supportedVersions")&&res.body().contains("2026-07-28");
   out.append(",\"application_complete\":"+app+",\"response_body\":"+q(res.body())+",\"status\":"+res.statusCode()+",\"tls\":{\"version\":"+q(s.getProtocol())+",\"cipher\":"+q(s.getCipherSuite())+",\"certificate_verified\":true,\"certificate_sha256\":"+q(java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getPeerCertificates()[0].getEncoded())))+"}");
  }catch(Exception e){out.append(",\"application_complete\":false,\"error\":"+q(e.toString()));}System.out.println(out+"}");
 }
 static String q(String s){return "\""+s.replace("\\","\\\\").replace("\"","\\\"").replace("\n","\\n").replace("\r","\\r")+"\"";}
}
