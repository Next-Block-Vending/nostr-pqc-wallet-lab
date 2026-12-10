"""Prepare public dependencies and run the synthetic Nostr interoperability checks."""
import argparse
from contextlib import nullcontext
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request


ROOT = Path(__file__).resolve().parent
CLIENT = "interop/nostr-client/"
PROJECTS = ("interop/RelayInterop.csproj", CLIENT + "native/NativeOnly.csproj",
            CLIENT + "PublishedClient.csproj", "interop/nip01/tests/Nip01Vectors.csproj")
VECTOR_DLL = "interop/nip01/tests/bin/Release/net10.0/Nip01Vectors.dll"
ASSEMBLIES = ("interop/bin/Release/net10.0/RelayInterop.dll", CLIENT + "native/bin/Release/net10.0/NativeOnly.dll",
              CLIENT + "bin/Release/net10.0/PublishedClient.dll", VECTOR_DLL)
ALBY_SHA256 = "647557b4282f8035a1156c30f52767fe559c649dacd247d37aa2daaf5afa8f56"
NAK = {
    "Linux": ("nak-v0.22.3-linux-amd64", "2eb9a16f86c865275983459b2c705d22d5dfbcf527026a279449cbf204d164fe"),
    "Windows": ("nak-v0.22.3-windows-amd64.exe", "6b65b6648b29e609e50122200da9275e9e8c3df0d31acc7bac124a147b8e58f9"),
}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def executable(provided, name):
    found = shutil.which(provided or name)
    if not found:
        raise ValueError(f"Install {name} or pass its executable path")
    return str(Path(found).resolve())


def run(args, env, timeout=240):
    result = subprocess.run([str(arg) for arg in args], cwd=ROOT, env=env, capture_output=True, timeout=timeout)
    if result.returncode:
        sys.stderr.buffer.write(result.stderr[-3500:] or result.stdout[-3500:])
        raise RuntimeError(f"{Path(args[0]).name} {' '.join(map(str,args[1:3]))} exited {result.returncode}")
    return result.stdout.decode("utf-8-sig").strip()


def public_environment(state, node, dotnet):
    # Copy system execution settings only. npm and NuGet receive explicit sources and isolated caches.
    system = {"PATH","SYSTEMROOT","WINDIR","COMSPEC","PATHEXT","PROGRAMFILES","PROGRAMFILES(X86)",
              "PROGRAMW6432","SYSTEMDRIVE","OS","PROCESSOR_ARCHITECTURE","NUMBER_OF_PROCESSORS",
              "LANG","LC_ALL","LC_CTYPE","TZ","USERPROFILE","HOME","APPDATA","LOCALAPPDATA"}
    env = {key:value for key,value in os.environ.items() if key.upper() in system}
    env["PATH"] = os.pathsep.join((str(Path(node).parent), str(Path(dotnet).parent), os.environ.get("PATH","")))
    for name, leaf in {"DOTNET_CLI_HOME":"dotnet-home", "NUGET_PACKAGES":"nuget-packages",
                       "NUGET_HTTP_CACHE_PATH":"nuget-http", "NUGET_PLUGINS_CACHE_PATH":"nuget-plugins",
                       "NUGET_SCRATCH":"nuget-scratch", "npm_config_cache":"npm-cache",
                       "TMPDIR":"tmp", "TEMP":"tmp", "TMP":"tmp"}.items():
        directory = state / leaf
        directory.mkdir(parents=True, exist_ok=True)
        env[name] = str(directory)
    for name in ("userconfig","globalconfig"):
        config = state / (name + ".npmrc")
        config.write_text("", encoding="utf-8")
        env["npm_config_" + name] = str(config)
    env.update({"DOTNET_HOST_PATH":dotnet, "DOTNET_ROOT":str(Path(dotnet).parent), "DOTNET_NOLOGO":"1",
                "DOTNET_CLI_TELEMETRY_OPTOUT":"1", "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE":"1",
                "DOTNET_CLI_USE_MSBUILD_SERVER":"0", "MSBUILDDISABLENODEREUSE":"1",
                "npm_config_registry":"https://registry.npmjs.org/"})
    return env


def npm_cli(node, provided):
    if provided:
        path = Path(provided).resolve()
    elif os.name == "nt":
        path = Path(node).parent / "node_modules/npm/bin/npm-cli.js"
    else:
        adjacent = Path(node).parent / "npm"
        path = adjacent.resolve() if adjacent.is_file() else Path(executable(None, "npm"))
    if not path.is_file():
        raise ValueError("Install Node with npm or pass --npm-cli /path/to/npm-cli.js")
    return str(path)


def assets(state, env, node, provision):
    if platform.machine().lower() not in ("x86_64","amd64") or platform.system() not in NAK:
        raise ValueError("The pinned public relay asset supports Linux x64 and Windows x64")
    tools = state / "tools"
    name, expected = NAK[platform.system()]
    relay = tools / name
    alby = tools / "alby/package/dist/alby-sdk.umd.js"
    if provision:
        tools.mkdir(parents=True, exist_ok=True)
        if not relay.exists():
            url = "https://github.com/fiatjaf/nak/releases/download/v0.22.3/" + name
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            request = urllib.request.Request(url, headers={"User-Agent":"nostr-pqc-wallet-lab"})
            with opener.open(request, timeout=60) as response:
                data = response.read()
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError("NAK release digest did not match")
            with relay.open("xb") as out:
                out.write(data)
            relay.chmod(0o755)
        if not alby.exists():
            run([node,"research/nip47/prepare.mjs",tools / "alby"], env)
    if not relay.is_file() or sha256(relay) != expected or not alby.is_file() or sha256(alby) != ALBY_SHA256:
        raise ValueError("Pinned NAK or Alby assets missing or changed; use --prepare-only with a fresh state directory")
    env.update({"NAK_BIN":str(relay),"ALBY_SDK_BUNDLE":str(alby)})
    return {"nakSha256":expected,"albyUmdSha256":ALBY_SHA256}


def versions(node, dotnet, env):
    node_version = run([node,"--version"],env)
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)",node_version)
    sdk = run([dotnet,"--version"],env)
    if not match or tuple(map(int,match.groups())) < (24,8,0) or not sdk.startswith("10."):
        raise ValueError("A Node runtime with ML-DSA/SQLite (24.8+) and a .NET 10 SDK are required")
    run([node,"--input-type=module","-e","import {generateKeyPairSync} from 'node:crypto'; import 'node:sqlite'; generateKeyPairSync('ml-dsa-65')"],env)
    return {"node":node_version,"dotnetSdk":sdk,"python":platform.python_version(),"os":platform.system(),"arch":platform.machine()}


def artifacts():
    return {name:sha256(ROOT / name) for name in (*ASSEMBLIES, "package-lock.json")}


def prepare(state, env, node, dotnet, npm):
    print("Installing locked npm dependencies and building the four Release projects.",file=sys.stderr,flush=True)
    run([node,npm,"ci","--ignore-scripts","--no-audit","--no-fund"],env)
    for project in PROJECTS:
        run([dotnet,"restore",project,"--locked-mode","--configfile",ROOT / "NuGet.Config","--disable-build-servers"],env)
        run([dotnet,"build",project,"-c","Release","--no-restore","--disable-build-servers","-p:UseSharedCompilation=false"],env)
    built = artifacts()
    (state / "prepared.json").write_text(json.dumps(built,sort_keys=True),encoding="utf-8")
    return built


def tests(env, node, dotnet):
    print("Running Node tests, NIP-01 vectors and the loopback protocol suites.",file=sys.stderr,flush=True)
    tap = run([node,"--test","--test-reporter=tap","pilot.test.mjs","enrollment.test.mjs"],env)
    count = re.search(r"^# pass (\d+)\s*$",tap,re.MULTILINE)
    if not count or int(count[1]) < 9 or not re.search(r"^# fail 0\s*$",tap,re.MULTILINE):
        raise ValueError("Missing Node test results")
    vectors = json.loads(run([dotnet,VECTOR_DLL],env))
    if vectors.get("bip340HashVectors") != 15 or vectors.get("independentlySignedNostrEvents") != 7 or vectors.get("directMalformedInputs", 0) < 14 or not vectors.get("checkedStructureAndMutations"):
        raise ValueError("Incomplete independent verifier vectors")
    scenarios = {}
    checks = [("verify.mjs",[],13),("pairing-model.mjs",[],17),("enrollment-lifecycle.mjs",[],8),
              ("enrollment-lifecycle.mjs",["--entry-guards"],10)]
    for script, flags, expected in checks:
        result = json.loads(run([node,CLIENT + script,*flags],env))
        rows = result["rows"]
        if len(rows) != expected or any(type(r.get("accepted")) is not bool for r in rows):
            raise ValueError("Incomplete fixture result from " + script)
        publications = [r.get("requestPublications",r.get("requests")) for r in rows]
        publications = [len(v) if isinstance(v,list) else v for v in publications]
        if any(type(value) is not int for value in publications):
            raise ValueError("Missing request count in " + script)
        scenario = {"cases":len(rows),"accepted":sum(r["accepted"] for r in rows),"requestPublications":sum(publications)}
        if flags:
            scenario["offerCutoffChecks"] = result["offerCutoffChecks"]
            if scenario["accepted"] or scenario["requestPublications"] or scenario["offerCutoffChecks"] != 5:
                raise ValueError("Entry guard results differ from expected")
        scenarios[" ".join([script,*flags])] = scenario
    admission = run([node,"interop/check.mjs","--replay","interop/admission-cases.json"],env)
    if "2 accepted and 5 rejected" not in admission:
        raise ValueError("Incomplete admission results")
    return {"nodeTestsPassed":int(count[1]),"nip01Vectors":vectors,"loopback":scenarios,"admission":{"accepted":2,"rejected":5}}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    phases = p.add_mutually_exclusive_group()
    phases.add_argument("--prepare-only",action="store_true",help="Download public assets, restore and build")
    phases.add_argument("--test-only",action="store_true",help="Replay from the previously prepared checkout and state directory")
    p.add_argument("--state-dir",type=Path,help="Persist isolated caches, public tools and build fingerprints")
    p.add_argument("--receipt",type=Path,help="Also write the JSON result to this file")
    p.add_argument("--dotnet",help="Path to the .NET 10 SDK host")
    p.add_argument("--node",help="Path to the Node executable")
    p.add_argument("--npm-cli",help="Path to npm's npm-cli.js")
    args = p.parse_args()
    if (args.prepare_only or args.test_only) and not args.state_dir:
        p.error("--state-dir is required with a separate phase")
    node, dotnet = executable(args.node,"node"), executable(args.dotnet,"dotnet")
    state_context = nullcontext(args.state_dir.resolve()) if args.state_dir else tempfile.TemporaryDirectory(prefix="nostr-pqc-lab-")
    with state_context as directory:
        state = Path(directory)
        if args.test_only and not (state / "prepared.json").is_file():
            raise ValueError("Prepare this state directory before offline replay")
        state.mkdir(parents=True,exist_ok=True)
        env = public_environment(state,node,dotnet)
        result = {"versions":versions(node,dotnet,env),"assets":assets(state,env,node,not args.test_only)}
        if args.test_only:
            built = artifacts()
            if json.loads((state / "prepared.json").read_text(encoding="utf-8")) != built:
                raise ValueError("Prepared assembly or dependency-lock fingerprint differs")
        else:
            npm = npm_cli(node,args.npm_cli)
            result["versions"]["npm"] = run([node,npm,"--version"],env)
            built = prepare(state,env,node,dotnet,npm)
        result["releaseArtifacts"] = built
        if not args.prepare_only:
            result["results"] = tests(env,node,dotnet)
        result["phase"] = "prepare" if args.prepare_only else "test" if args.test_only else "full"
        result["finishedUtc"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
        output = json.dumps(result,indent=2) + "\n"
        if args.receipt:
            args.receipt.write_text(output,encoding="utf-8")
        print(output,end="")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(str(error))
