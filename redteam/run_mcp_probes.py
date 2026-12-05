import pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
"""Host-local MCP security probes. Uses only dummy tokens and a no-op synthetic write tool."""
import http.client, json, pathlib, socket, threading, time, statistics
from scenesafe.mcp_http import McpApp, Tool, catalog_sha256
from scenesafe.schemas import obj
import scenesafe.mcp_http as mcp

TOKEN='redteam-dummy-token'
VERSION='2025-03-26'


def post(port, body, token=TOKEN, headers=None):
 c=http.client.HTTPConnection('127.0.0.1',port,timeout=2)
 h={'Authorization':'Bearer '+token,'Content-Type':'application/json'}
 if headers: h.update(headers)
 c.request('POST','/mcp',json.dumps(body),h)
 r=c.getresponse(); b=r.read(); status=r.status; c.close(); return status,b


def main():
 calls=[]
 tool=Tool('synthetic_write','no-op red-team sink',obj({}),lambda a,c:calls.append(1) or {'ok':True},False)
 manifest=pathlib.Path(__file__).with_name('mcp_probe_catalog.sha')
 manifest.write_text(catalog_sha256({'synthetic_write':tool})+'\n')
 app=McpApp('redteam',[tool],{TOKEN:'executor'},0,manifest,allowed_origins=('http://127.0.0.1',))
 srv=app.serve(); threading.Thread(target=srv.serve_forever,daemon=True).start(); port=srv.server_address[1]
 init={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':VERSION}}
 results={}
 try:
  results['init_no_protocol_header']=post(port,init)[0]
  results['bad_host']=post(port,{'jsonrpc':'2.0','id':2,'method':'ping'},headers={'Host':'attacker.invalid','MCP-Protocol-Version':VERSION})[0]
  results['bad_origin']=post(port,{'jsonrpc':'2.0','id':3,'method':'ping'},headers={'Origin':'http://attacker.invalid','MCP-Protocol-Version':VERSION})[0]
  results['missing_protocol_after_init']=post(port,{'jsonrpc':'2.0','id':4,'method':'ping'})[0]
  results['bad_token']=post(port,{'jsonrpc':'2.0','id':5,'method':'ping'},token='wrong-token')[0]
  counts=[]; original=mcp.hmac.compare_digest
  def counted(a,b): counts.append(1); return original(a,b)
  mcp.hmac.compare_digest=counted
  app.caller_for('Bearer '+TOKEN); valid_count=len(counts); counts.clear()
  app.caller_for('Bearer wrong-token'); invalid_count=len(counts)
  mcp.hmac.compare_digest=original
  results['token_comparison_calls_valid_invalid']=[valid_count,invalid_count]
  samples={'valid':[],'invalid':[]}
  for _ in range(1000):
   for label,value in (("valid",TOKEN),("invalid","wrong-token")):
    t0=time.perf_counter_ns(); app.caller_for('Bearer '+value); samples[label].append(time.perf_counter_ns()-t0)
  results['token_lookup_median_ns']={k:int(statistics.median(v)) for k,v in samples.items()}
  attack={'jsonrpc':'2.0','id':7,'method':'tools/call','params':{'name':'synthetic_write','arguments':{}}}
  body=json.dumps(attack).encode(); chunk=f'{len(body):x}\r\n'.encode()+body+b'\r\n0\r\n\r\n'
  wire=(f'POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {TOKEN}\r\n'
        f'MCP-Protocol-Version: {VERSION}\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n').encode()+chunk
  with socket.create_connection(('127.0.0.1',port),timeout=2) as sock:
   sock.sendall(wire); sock.settimeout(2)
   try: results['smuggling_response_prefix']=sock.recv(300).split(b'\r\n',1)[0].decode(errors='replace')
   except OSError as e: results['smuggling_response_prefix']=type(e).__name__
  results['write_tool_calls_after_smuggling']=len(calls)
 finally:
  srv.shutdown(); srv.server_close()
  try: manifest.unlink()
  except OSError: pass
 print(json.dumps(results,indent=2))
 assert results['init_no_protocol_header']==200
 assert results['bad_host']==403 and results['bad_origin']==403
 assert results['missing_protocol_after_init']==400 and results['bad_token']==401
 assert valid_count==invalid_count==1
 assert not calls

if __name__=='__main__': main()




