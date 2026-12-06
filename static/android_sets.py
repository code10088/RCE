"""Device-specific APK selection using the official bundletool targeting model."""
import json
import os
from pathlib import Path
import subprocess
import shutil
from zipfile import ZipFile

if __package__:
    from .trusted import ROOT, download, digest
else:
    from trusted import ROOT, download, digest

VERSION = "1.18.3"
JAR = ROOT / "tools/bundletool" / f"bundletool-{VERSION}.jar"
URL = f"https://github.com/google/bundletool/releases/download/{VERSION}/bundletool-all-{VERSION}.jar"
SHA = "a099cfa1543f55593bc2ed16a70a7c67fe54b1747bb7301f37fdfd6d91028e29"


def targeted(path, output, spec):
    output.mkdir(parents=True, exist_ok=True)
    download(URL, JAR, SHA)
    home = output / "java-home"
    home.mkdir()
    env = dict(os.environ, ANDROID_USER_HOME=str(home), ANDROID_SDK_HOME=str(home),
               ANDROID_PREFS_ROOT=str(home))
    def run(command, *args):
        subprocess.run(["java", "-Duser.home=" + str(home), "-jar", str(JAR), command, *args],
                       env=env, check=True, timeout=600, capture_output=True, text=True, errors="replace")

    opts = []
    if spec:
        spec = Path(spec).expanduser().resolve(strict=True)
        data = json.loads(spec.read_text("utf-8-sig"))
        for key in ("supportedAbis", "supportedLocales", "screenDensity", "sdkVersion"):
            if not data.get(key):
                raise ValueError("Missing device spec field: " + key)
        opts.append("--device-spec=" + str(spec))
    try:
        if path.suffix.lower() == ".aab":
            archive = output / "selected.apks"
            run("build-apks", "--bundle=" + str(path), "--output=" + str(archive),
                *(opts or ["--mode=universal"]))
        else:
            archive = path
        if spec:
            folder = output / "matched"
            run("extract-apks", "--apks=" + str(archive), "--output-dir=" + str(folder), *opts)
            paths = list(folder.rglob("*.apk"))
        else:
            universal = output / "universal.apk"
            with ZipFile(archive) as z:
                with z.open("universal.apk") as source, universal.open("xb") as f:
                    shutil.copyfileobj(source, f)
            paths = [universal]
    except subprocess.CalledProcessError as e:
        raise ValueError("bundletool failed: " + (e.stdout + e.stderr)[-1600:]) from e
    if not paths:
        raise ValueError("No device-compatible APK selected")
    paths.sort(key=lambda p: (p.name.lower() not in ("base.apk", "base-master.apk"), p.name))
    return paths, dict(source=path.name, sha256=digest(path), bundletool=VERSION,
                       mode="device" if spec else "universal", device_spec=data if spec else None,
                       selected=[p.name for p in paths])
