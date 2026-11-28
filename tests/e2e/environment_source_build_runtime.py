"""Owned Linux Podman source ZIP -> isolated image -> running HTTP acceptance."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infra/dev"))
from configure_dast import guest, private_json  # noqa: E402

SCRIPT = r"""
import hashlib, json, shutil, sys, tempfile, time, uuid, zipfile
from pathlib import Path
payload=json.load(sys.stdin)
with tempfile.TemporaryDirectory(prefix='asoc-build-proof-') as folder:
 root=Path(folder)
 for name, content in payload['modules'].items():
  path=root/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_text(content)
 sys.path.insert(0,str(root))
 from services.dast.source_build import build
 from services.dast import runtime, source_build
 original_build=source_build.isolated_build
 def diagnose(*args,**kwargs):
  try: return original_build(*args,**kwargs)
  except Exception:
   print(kwargs['log'].read_text()[-6000:],file=sys.stderr); raise
 source_build.isolated_build=diagnose
 archive=root/'input.zip'
 with zipfile.ZipFile(archive,'w') as z:
  z.writestr('app.py', 'from http.server import BaseHTTPRequestHandler, HTTPServer\nclass H(BaseHTTPRequestHandler):\n def do_GET(self):\n  self.send_response(200); self.end_headers(); self.wfile.write(b"source-build-ok")\n def log_message(self,*a): pass\nHTTPServer(("0.0.0.0",8080),H).serve_forever()\n')
 lease={'source':{'snapshot_id':str(uuid.uuid4()),'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'input_path':'owned-fixture','repository':'','commit_sha':''},'build_profile':{'id':'python-offline','stack':'auto','base_image':payload['image'],'workdir':'.','timeout_seconds':120,'build_argv':['python3','-c','import ast,pathlib,socket; pathlib.Path("build-proof.txt").write_text("writable"); ast.parse(pathlib.Path("app.py").read_text()); s=socket.socket(); s.settimeout(1); assert s.connect_ex(("192.168.5.15",18088)) != 0']},'configuration':{'application':{'port':8080}}}
 evidence=build(lease,lambda path,dest:shutil.copyfile(archive,dest))
 name='asoc-source-build-proof-'+uuid.uuid4().hex
 network=name
 try:
  runtime.command(['network','create','--internal',network])
  runtime.command(['run','-d','--name',name,'--pull=never','--network',network,'--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=64','--memory=128m',evidence['image_id']])
  for attempt in range(15):
   try:
    answer=runtime.command(['exec',name,'python3','-c','import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8080/").read().decode())'])
    assert answer.strip()==b'source-build-ok'; break
   except runtime.BoundaryError:
    time.sleep(.3)
  else: raise AssertionError('Application never became reachable')
  inspect=json.loads(runtime.command(['inspect',name]))[0]
  assert inspect['Config']['User']=='65534:65534'
  assert not inspect['HostConfig'].get('PortBindings')
  assert len(inspect['NetworkSettings']['Networks'])==1
  print(json.dumps({'status':'passed','build_evidence':evidence,'application_http_status':200,'nonroot':True,'internal_network':True,'source_fixture_only':True}))
 finally:
  runtime.command(['rm','--force',name])
  runtime.command(['network','rm',network])
"""


def main():
    state = json.loads((ROOT / ".local/environment-fixture-state.json").read_text())
    modules = {
        "services/dast/" + name: (ROOT / "services/dast" / name).read_text()
        for name in ["source_build.py", "runtime.py", "environments.py", "network_gateway.py"]
    }
    result = guest(
        "python3",
        "-c",
        SCRIPT,
        input=json.dumps({"modules": modules, "image": state["runtime_image"]}).encode(),
        check=False,
    )
    if result.returncode:
        print(result.stderr.decode()[-5000:])
        raise SystemExit(result.returncode)
    evidence = json.loads(result.stdout)
    private_json(ROOT / ".local/evidence/environment-source-build.json", evidence)
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
