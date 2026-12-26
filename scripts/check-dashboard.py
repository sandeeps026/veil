"""Run local dashboard regression checks in a disposable project."""
from pathlib import Path
import tempfile,os,subprocess,sys
exe=str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory(prefix='veil-release-') as tmp:
    root=Path(tmp)
    work=root/"project with spaces"
    work.mkdir()
    state=root/"state"
    env={k:v for k,v in os.environ.items() if k.upper() in ['SYSTEMROOT','COMSPEC','PATH','WINDIR','PATHEXT','TEMP','TMP']}
    env.update(VEIL_HOME=str(state),USERPROFILE=tmp,HOME=tmp,APPDATA=tmp,XDG_CONFIG_HOME=tmp)
    tools=root/"installed tools"
    tools.mkdir()
    (tools/("codex.exe" if os.name=="nt" else "codex")).touch()
    env["PATH"]=str(tools)+os.pathsep+env["PATH"]
    env["SHELL"]="/bin/bash"
    import json,urllib.request as req,urllib.error
    (work/'veil.toml').write_text("[secrets.EXAMPLE_TOKEN]\ndomains=['example.test']\n")
    config = root / "Library" / "Application Support" if sys.platform == "darwin" else root
    editors = {"vscode":"Code", "cursor":"Cursor", "windsurf":"Windsurf"}
    paths = {key:config / name / "User" / "settings.json" for key,name in editors.items()}
    original = b'{\r\n  // example\r\n  "editor.fontSize": 14,\r\n  "http.proxy":"http://old.test:3128"\r\n}\r\n'
    for path in paths.values():
        path.parent.mkdir(parents=True)
        path.write_bytes(original)
    def gui(command, editor):
        subprocess.run([exe,"gui",command,editor],cwd=work,env=env,check=True,
                       capture_output=True,timeout=10)
    with subprocess.Popen([exe,'dashboard','--no-open'],cwd=work,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
        try:
            url=proc.stdout.readline().strip().decode()
            assert url.startswith('http://127.0.0.1:'), 'Expected a local dashboard URL'
            origin,key=url.split('/#')
            def call(path,status=200,token=key,post=None,source=origin,extra={}):
                hdrs={'Origin':source,'X-Veil-Key':token,'Content-Type':'application/json',**extra}
                data=None if post is None else json.dumps(post).encode()
                request=req.Request(origin+path,data,headers=hdrs)
                try:out=req.build_opener(req.ProxyHandler({})).open(request,timeout=10)
                except urllib.error.HTTPError as e:out=e
                assert out.status==status,(path,status,out.status)
                return out.read()
            assert b'Overview' in call('/',token='')
            assert key.encode() not in call('/app.js')
            call('/api',403,token='')
            call('/api',403,extra={'Host':'wrong.test'})
            initial=json.loads(call('/api'))
            assert "EXAMPLE_TOKEN" in initial["keys"] and initial["welcome"]
            assert "codex" in initial["agents"] and initial["wrappers"] is False
            assert all(ed["installed"] and not ed["managed"] for ed in initial["editors"])
            for name,path in paths.items():
                gui("configure",name)
                assert b"127.0.0.1:" in path.read_bytes() and b"// example" in path.read_bytes()
                state_now = json.loads(call("/api"))
                assert [ed["name"] for ed in state_now["editors"] if ed["managed"]] == [name]
                assert all(p.read_bytes() == original for other,p in paths.items() if other != name)
                gui("restore",name)
                assert path.read_bytes() == original
            call('/action',422,post={'name':'editor_on','target':'all'})
            call('/action',422,post={'name':'editor_on','target':'unknown'})
            call('/action',422,post={'name':'shell_on','agents':['unknown']})
            call('/action',422,post={'name':'shell_on','agents':[]})
            call('/action',post={'name':'shell_on','agents':['codex']})
            assert json.loads(call('/api'))['wrappers']
            call('/action',422,post={'name':'shell_on','agents':['codex']})
            call('/action',post={'name':'shell_off'})
            assert not json.loads(call('/api'))['wrappers']
            call('/action',post={'name':'finish'})
            assert not json.loads(call('/api'))['welcome']
            action={'name':'allow','host':'example.test','minutes':15}
            call('/action',403,post=action,source='http://wrong.test')
            call('/action',422,post={'name':'invalid'})
            call('/action',post=action)
            assert b'example.test' in call('/api')
            call('/action',post={'name':'revoke','host':'example.test'})
            assert b'example.test' not in call('/api')
            call('/action',post={'name':'verify'})
            call('/action',400,post={'name':'verify','unexpected':True})
            call('/action',413,post={'name':'verify','host':'a'*4096})
            print("Editor configuration and restoration, dashboard access, origin, host, actions, grant, revoke, verify passed",flush=True)
        finally:
            proc.terminate()
            proc.wait(timeout=5)