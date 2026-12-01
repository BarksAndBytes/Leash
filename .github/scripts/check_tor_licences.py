"""Checks the licence declared by each Tor binary artifact Leash documents, and lists what is inside.

Fails if an artifact has no licence or one that is not permissive. Runs in CI (needs internet).
"""
import io
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

CENTRAL = "https://repo1.maven.org/maven2"
ARTIFACTS = [
    ("info.guardianproject", "tor-android"),
    ("org.briarproject", "tor-android"),
    ("org.briarproject", "tor-linux"),
    ("org.briarproject", "tor-windows"),
]
PERMISSIVE = ("bsd", "mit", "apache")
NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def get(url):
    with urllib.request.urlopen(url, timeout=60) as r:
        return r.read()


def text(el, path):
    found = el.find(path, NS)
    if found is None:
        found = el.find(path.replace("m:", ""))
    return found.text.strip() if found is not None and found.text else None


failed = False
for group, artifact in ARTIFACTS:
    base = f"{CENTRAL}/{group.replace('.', '/')}/{artifact}"
    meta = ET.fromstring(get(f"{base}/maven-metadata.xml"))
    version = meta.findtext("versioning/release") or meta.findtext("versioning/latest")
    pom = ET.fromstring(get(f"{base}/{version}/{artifact}-{version}.pom"))
    licences = []
    for lic in pom.iter():
        if lic.tag.endswith("license"):
            name = next((c.text for c in lic if c.tag.endswith("name")), None)
            url = next((c.text for c in lic if c.tag.endswith("url")), None)
            licences.append(f"{name} ({url})")
    ok = bool(licences) and all(any(p in l.lower() for p in PERMISSIVE) for l in licences)
    print(f"{group}:{artifact}:{version}  licences={licences or 'NONE DECLARED'}  {'OK' if ok else 'NOT OK'}")
    if not ok:
        failed = True
    for ext in ("jar", "aar"):
        try:
            data = get(f"{base}/{version}/{artifact}-{version}.{ext}")
        except Exception:
            continue
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if not info.is_dir():
                    print(f"    {ext}: {info.filename}  {info.file_size} bytes")
        break

if failed:
    print("\nAt least one Tor binary artifact does not declare a permissive licence. Do not bundle it.")
    sys.exit(1)
