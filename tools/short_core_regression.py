#!/usr/bin/env python3
"""Short Core checks; all details go only to encrypted report, never stdout."""
import base64
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import urllib.request
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

EXPECTED = {
    "dts_d10_5_frames": "20dbc5bbc56e4c19bf7ef65544e43675d647cd0c685e031a48e3ea1832082da8",
    "dts_51_lfe": "42741152f0dcfa803056fd211da469fd501a1da63958884b22e490bdf079b56f",
    "dts_joint_5_frames": "d910799635ebab40218cecce72df1a86421943db5f5435818a14507300330cf3",
}
REFS = {
    "dts_51_lfe": "dts_51_lfe_ffmpeg_ref.s32",
    "dts_joint_5_frames": "dts_joint_5_frames_ffmpeg_ref.s32",
}

def run(command, *, cwd=None, timeout=60):
    p = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=timeout, check=False)
    if p.returncode != 0:
        raise RuntimeError("command failed (exit " + str(p.returncode) + "): " +
                           " ".join(pathlib.Path(str(x)).name for x in command) +
                           "\n" + p.stdout[-6000:])
    return p.stdout[-3000:]

def make_fragment(raw):
    result = bytearray(b"MTIDTS01" + struct.pack(">II", 1, 0))
    pos = count = 0
    while pos < len(raw):
        h = raw[pos:pos+12]
        if len(h) != 12 or h[:4] != bytes.fromhex("7ffe8001"):
            raise RuntimeError("invalid Core frame sync")
        size = ((int.from_bytes(h[5:8], "big") >> 4) & 0x3fff) + 1
        if size < 96 or pos + size > len(raw):
            raise RuntimeError("invalid Core frame size")
        result.extend(struct.pack(">IqI", size, 0, 0))
        result.extend(raw[pos:pos+size])
        pos += size
        count += 1
    result.extend(bytes(4))
    return result, count

def compare_bytes(raw, ref):
    n = min(len(raw), len(ref)) // 4
    if len(raw) % 4 or len(ref) % 4:
        return {"status": "SIZE_MISMATCH", "actual_bytes": len(raw), "reference_bytes": len(ref)}
    fmt = "<" + str(n) + "i"
    a = struct.unpack(fmt, raw[:n*4])
    b = struct.unpack(fmt, ref[:n*4])
    mismatches = sum(x != y for x, y in zip(a, b))
    return {"mismatching_samples": mismatches, "compared_samples": n,
            "first_mismatch": next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), None),
            "max_absolute_difference": max((abs(x-y) for x,y in zip(a,b)),default=0),
            "same_length": len(raw) == len(ref)}

def collect(source, root, report):
    project = root / "project"
    project.mkdir()
    run(["unzip", "-q", str(source / "MTI_full.zip"), "-d", str(project)])
    choices = list(project.rglob("DtsCoreSideInfoDecoder.java"))
    if not choices:
        raise RuntimeError("Core source directory absent")
    src = choices[0].parent
    overlay = source / "app/src/main/java/dev/mark/mediatrackinspector"
    for f in overlay.glob("*.java"):
        (src / f.name).write_bytes(f.read_bytes())
    (src / "DtsCoreSubbandDequantizer.java").write_bytes(
        (source / "DtsCoreSubbandDequantizer.java").read_bytes())
    dst = root / "classes"
    dst.mkdir()
    test = source / "testbench/ffmpeg-stage2/mti-core-compare"
    sources = sorted(str(p) for p in src.glob("DtsCore*.java")
                     if not p.name.endswith("Activity.java") and "Test" not in p.name)
    cmd = ["javac", "-encoding", "UTF-8", "-source", "7", "-target", "7",
           "-sourcepath", str(src), "-d", str(dst),
           str(test / "android/content/res/AssetManager.java")] + sources + [
           str(test / "MtiCoreCompareHarness.java")]
    run(cmd, timeout=100)
    report["compile"] = "PASS"
    assets = list(project.rglob("dcadata.c"))
    if not assets:
        raise RuntimeError("Core assets missing")
    fix = source / "testbench/audio-block/fixtures"
    for name, digest in EXPECTED.items():
        raw = (fix / (name + ".bin")).read_bytes()
        frag, frames = make_fragment(raw)
        fragment = root / (name + ".dtsfrag")
        fragment.write_bytes(frag)
        pcm = root / (name + ".s32")
        run(["java", "-cp", str(dst), "MtiCoreCompareHarness",
             str(assets[0].parent), str(fragment), str(pcm)], timeout=45)
        data = pcm.read_bytes()
        got = hashlib.sha256(data).hexdigest()
        item = {"frames": frames, "pcm_bytes": len(data), "sha256": got,
                "expected_sha256": digest, "bit_exact": got == digest}
        if name in REFS:
            item["reference_comparison"] = compare_bytes(
                data, (fix / REFS[name]).read_bytes())
        report["core"][name] = item
    report["x96"] = "COMPILED_ONLY_NO_INDEPENDENT_FIXTURE"
    report["recovery"] = "NOT_TESTED_NO_SHORT_FIXTURE"

def deliver(report):
    public_b64 = "".join(os.environ["MTI_REPORT_PUBLIC_KEY_B64"].split())
    public = serialization.load_pem_public_key(base64.b64decode(public_b64, validate=True))
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    cipher = AESGCM(key).encrypt(nonce, json.dumps(report, sort_keys=True).encode(),
                                 b"mti-report-v1")
    wrapped = public.encrypt(key, padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    b64 = lambda x: base64.b64encode(x).decode("ascii")
    envelope = (json.dumps({"version": 1, "run_id": os.environ["GITHUB_RUN_ID"],
                            "nonce": b64(nonce), "wrapped_key": b64(wrapped),
                            "ciphertext": b64(cipher)}, sort_keys=True) + "\n").encode()
    url = ("https://api.github.com/repos/st0p0r/MTI-Test-Reports/contents/reports/" +
           os.environ["GITHUB_RUN_ID"] + ".json")
    headers = {
        "Authorization": "Bearer " + os.environ["MTI_REPORTS_TOKEN"],
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "mti-private-core-short-run",
    }
    body = json.dumps({"message": "Encrypted short Core check " +
                       os.environ["GITHUB_RUN_ID"], "content": b64(envelope)}).encode()
    with urllib.request.urlopen(urllib.request.Request(
            url, data=body, headers=headers, method="PUT"), timeout=25) as response:
        assert response.status == 201
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers),
                                timeout=25) as response:
        data = json.load(response)
    assert base64.b64decode(data["content"]) == envelope

def main():
    report = {"type": "mti-short-core-regression", "run_id": os.environ["GITHUB_RUN_ID"],
              "core": {}, "overall": "IN_PROGRESS"}
    try:
        with tempfile.TemporaryDirectory(prefix="mti-core-") as tmp:
            collect(pathlib.Path(sys.argv[1]), pathlib.Path(tmp), report)
        report["overall"] = ("BIT_EXACT" if all(
            x["bit_exact"] for x in report["core"].values()) else "MISMATCH")
    except Exception as e:
        report["overall"] = "ERROR"
        report["error"] = str(e)[-6000:]
    try:
        deliver(report)
    except Exception:
        print("PRIVATE_REPORT_DELIVERY=FAIL", flush=True)
        return 1
    print("PRIVATE_REPORT_DELIVERY=PASS", flush=True)
    print("CORE_CHECK=" + report["overall"], flush=True)
    return 0

if __name__ == "__main__":
    sys.exit(main())
