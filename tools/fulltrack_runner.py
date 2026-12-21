import os, pathlib, subprocess, json, base64, urllib.request, sys
import yaml
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
root=pathlib.Path(sys.argv[1]).resolve()
tmp=pathlib.Path(os.environ["RUNNER_TEMP"])
attempt=int(os.environ.get("GITHUB_RUN_ATTEMPT", "1"))
run_id=os.environ["GITHUB_RUN_ID"]
report_id=run_id if attempt == 1 else run_id+"-attempt"+str(attempt)
report={"run_id":report_id,"type":"baraka-fulltrack","steps":[]}
env=os.environ.copy()
for k in ("MTI_SOURCE_TOKEN","MTI_REPORTS_TOKEN","MTI_REPORT_PUBLIC_KEY_B64","GITHUB_TOKEN","GH_TOKEN","ACTIONS_RUNTIME_TOKEN"):
    env.pop(k,None)
env.update(GITHUB_WORKSPACE=str(root),GITHUB_REPOSITORY="st0p0r/-MTI-Test-Files",GITHUB_STEP_SUMMARY=str(tmp/"private-summary.txt"),GITHUB_OUTPUT=str(tmp/"private-output.txt"))
try:
    mode = sys.argv[2] if len(sys.argv) == 3 else "fulltrack"
    if mode not in ("fulltrack", "compile", "smoke", "zero", "profiles"):
        raise ValueError("Unsupported runner mode")
    compile_only = mode == "compile"
    smoke = mode == "smoke"
    workflow=yaml.safe_load((root/(".github/workflows/mti-baraka-zero-ffmpeg.yml" if mode != "fulltrack" else ".github/workflows/mti-baraka-fulltrack-pcm.yml")).read_text())
    steps=workflow["jobs"]["standalone" if mode != "fulltrack" else "diagnose-baraka"]["steps"]
    if mode == "zero":
        report["type"]="baraka-zero-ffmpeg"
        deny=tmp/"deny-ffmpeg"
        deny.mkdir(exist_ok=True)
        for name in ("ffmpeg", "ffprobe", "ffplay"):
            p=deny/name
            p.write_text("#!/bin/sh\necho Forbidden FFmpeg execution >&2\nexit 99\n")
            p.chmod(0o755)
        env["PATH"]=str(deny)+os.pathsep+env["PATH"]
    if mode == "profiles":
        report["type"]="dts-profile-smoke"
        steps=[s for s in steps if s.get("name")=="Decode Core and export MTI sidecars"]
        steps.append({"name":"Probe DTS profiles","run":"""
set -euo pipefail
python3 testbench/ffmpeg-stage2/mti-core-compare/test_profile_core_sidecars.py
sudo apt-get update -qq
sudo apt-get install -y mkvtoolnix ffmpeg
OUT="$RUNNER_TEMP/mti-core"
ASSET="$(find "$OUT/project" -type f -name dcadata.c -print -quit)"
test -n "$ASSET"
mkdir -p "$RUNNER_TEMP/profiles"
python3 testbench/ffmpeg-stage2/mti-core-compare/download_profile_assets.py "$RUNNER_TEMP/profiles"
python3 - <<'PY'
import json, os, pathlib, subprocess
root=pathlib.Path(os.environ["RUNNER_TEMP"])/"profiles"
extracted=0
for p in sorted(root.iterdir()):
    if p.suffix.lower()==".dts": continue
    if p.suffix.lower() not in (".mkv",".m2ts",".mp4",".ts"): continue
    probe=subprocess.run(["mkvmerge","-J",str(p)],capture_output=True,text=True)
    if probe.returncode:
        print("PROBE_FAILED",p.name,probe.stderr[-200:],flush=True)
        continue
    for t in json.loads(probe.stdout).get("tracks",[]):
        if t.get("type")=="audio" and "DTS" in (t.get("codec","")+t.get("properties",{}).get("codec_id","")).upper():
            print("DTS_TRACK",p.name,t.get("codec"),"id",t["id"],flush=True)
            dest=root/(p.stem+"-"+str(t["id"])+".dts")
            subprocess.run(["mkvextract","tracks",str(p),str(t["id"])+":"+str(dest)],check=True,stdout=subprocess.DEVNULL)
            extracted+=1
print("DTS_EXTRACTED_TRACKS",extracted,flush=True)
if not extracted and not list(root.glob("*.dts")):
    raise RuntimeError("No DTS streams extracted from published assets")
PY
python3 testbench/ffmpeg-stage2/mti-core-compare/profile_smoke.py "$RUNNER_TEMP/profiles" "$OUT/classes" "$(dirname "$ASSET")" "$OUT/profile-results"
"""})
    if compile_only:
        report["type"]="java17-compile"
        steps=[s for s in steps if s.get("name") in ("Compile MTI XLL decoder","Decode Core and export MTI sidecars")]
        assert len(steps)==2
    if smoke:
        report["type"]="java17-exss-smoke"
        steps=[s for s in steps if s.get("name") in (
            "Download and verify Baraka source",
            "Extract DTS-HD MA track without re-encoding",
            "Decode Core and export MTI sidecars")]
        assert len(steps)==3
        steps.append({"name":"Verify split EXSS in native Java Core decoder","run":"""
set -euo pipefail
OUT="$RUNNER_TEMP/mti-core"
ASSET="$(find "$OUT/project" -type f -name dcadata.c -print -quit)"
test -n "$ASSET"
python3 testbench/ffmpeg-stage2/mti-core-compare/smoke_split_exss.py \\
  "$RUNNER_TEMP/baraka.dts" "$RUNNER_TEMP/mti-exss-smoke" \\
  "$OUT/classes" "$(dirname "$ASSET")"
"""})
    for i,step in enumerate(steps):
        if "uses" in step: continue
        name=step["name"]
        if step.get("if")=="always()": continue
        if name in ("Download and verify Baraka source", "Probe DTS profiles"):
            code=step["run"]
            e=dict(env,GH_TOKEN=os.environ["MTI_SOURCE_TOKEN"])
        else:
            code=step["run"]
            if (compile_only or smoke or mode == "profiles") and name=="Decode Core and export MTI sidecars":
                code=code.split("\npython3 ",1)[0]
                assert "javac " in code and "inventory_baraka" not in code
            e=env
        log=tmp/("private-step-%d.log"%i)
        pathlib.Path(env["GITHUB_OUTPUT"]).write_text("")
        with log.open("wb") as f:
            p=subprocess.run(["bash","--noprofile","--norc","-e","-o","pipefail","-c",code],cwd=root,env=e,stdout=f,stderr=subprocess.STDOUT)
        with log.open("rb") as f:
            f.seek(max(0,log.stat().st_size-24000))
            tail=f.read().decode(errors="replace")
        report["steps"].append({"name":name,"exit":p.returncode,"tail":tail})
        if p.returncode: break
    report["overall"]="PASS" if report["steps"] and all(x["exit"]==0 for x in report["steps"]) else "FAIL"
except Exception as e:
    report.update(overall="ERROR",error=str(e))
try:
    p=pathlib.Path(env["GITHUB_STEP_SUMMARY"])
    if p.exists(): report["summary"]=p.read_text(errors="replace")[-100000:]
    key=AESGCM.generate_key(bit_length=256)
    nonce=os.urandom(12)
    pub=serialization.load_pem_public_key(base64.b64decode("".join(os.environ["MTI_REPORT_PUBLIC_KEY_B64"].split()),validate=True))
    b64=lambda x:base64.b64encode(x).decode()
    # Redact all credential values before they enter even the encrypted report.
    import re
    safe_report = json.dumps(report)
    for name in ("MTI_SOURCE_TOKEN","MTI_REPORTS_TOKEN","GITHUB_TOKEN","GH_TOKEN","ACTIONS_RUNTIME_TOKEN"):
        secret = os.environ.get(name)
        if secret and len(secret) > 6:
            safe_report = safe_report.replace(secret, "[REDACTED]")
    safe_report = re.sub(r"github_pat_[A-Za-z0-9_]+", "[REDACTED_GH_PAT]", safe_report)
    envelope=json.dumps(dict(version=1,run_id=report["run_id"],nonce=b64(nonce),wrapped_key=b64(pub.encrypt(key,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))),ciphertext=b64(AESGCM(key).encrypt(nonce,safe_report.encode(),b"mti-report-v1")))).encode()
    headers={"Authorization":"Bearer "+os.environ["MTI_REPORTS_TOKEN"],"Accept":"application/vnd.github+json","User-Agent":"mti-fulltrack"}
    base="https://api.github.com/repos/st0p0r/MTI-Test-Reports/contents/"
    def publish(path, replace=False):
        import urllib.error
        url=base+path
        payload=dict(message="Encrypted test report",content=b64(envelope))
        if replace:
            try:
                with urllib.request.urlopen(urllib.request.Request(url,headers=headers),timeout=60) as r:
                    payload["sha"]=json.load(r)["sha"]
            except urllib.error.HTTPError as exc:
                if exc.code!=404: raise
        with urllib.request.urlopen(urllib.request.Request(url,data=json.dumps(payload).encode(),headers=headers,method="PUT"),timeout=60) as r:
            assert r.status in (200,201)
        with urllib.request.urlopen(urllib.request.Request(url,headers=headers),timeout=60) as r:
            assert base64.b64decode(json.load(r)["content"])==envelope
    publish("reports/"+report["run_id"]+".json")
    if mode in ("zero","fulltrack","profiles"):
        publish("latest-profile.json" if mode=="profiles" else "latest-baraka.json",replace=True)
    print("PRIVATE_REPORT_DELIVERY=PASS")
    print("FULLTRACK_RESULT="+report["overall"])
    if report["overall"]!="PASS":
        sys.exit(1)
except Exception:
    print("PRIVATE_REPORT_DELIVERY=FAIL")
    sys.exit(1)
