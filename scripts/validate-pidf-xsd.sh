#!/usr/bin/env bash
# Validate every embedded PIDF-LO XML payload (locationByValue,
# crossStreetByValue, intersectingStreetByValue) in one or more EIDO JSON files
# against the authoritative IETF/IANA/OGC XSD schemas using xmllint (libxml2).
#
# Schemas are fetched into git-ignored ./vendor-ietf on first run (never
# committed). Requires Python 3 and the xmllint executable from libxml2.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <eido.json> [more.json ...]" >&2
  exit 2
fi

if ! command -v xmllint >/dev/null 2>&1; then
  echo "Install xmllint from libxml2 (libxml2-utils on Debian or Ubuntu) and put it on PATH." >&2
  exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "Install Python 3 and put python3 on PATH." >&2
  exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dest="${root}/vendor-ietf"

if [[ ! -f "${dest}/pidflo-all.xsd" ]]; then
  echo "Fetching authoritative IETF/IANA/OGC PIDF-LO XSD schemas into ${dest}..."
  mkdir -p "${dest}/gml"
  python3 - "${dest}" <<'PY'
import glob, os, re, sys, urllib.request

dest = sys.argv[1]
def fetch(url, rel):
    path = os.path.join(dest, rel)
    if not os.path.exists(path):
        data = urllib.request.urlopen(url, timeout=45).read()
        with open(path, "wb") as f:
            f.write(data)

# 1. IANA XML Registry + W3C xml.xsd + RFC 3863 (for pidf.xsd)
fetch("https://www.w3.org/2001/xml.xsd", "xml.xsd")
fetch("https://www.iana.org/assignments/xml-registry/schema/pidf/common-schema.xsd", "common-schema.xsd")
fetch("https://www.iana.org/assignments/xml-registry/schema/pidf/data-model.xsd", "data-model.xsd")
fetch("https://www.iana.org/assignments/xml-registry/schema/pidf/geopriv10.xsd", "geopriv10.xsd")
fetch("https://www.iana.org/assignments/xml-registry/schema/pidf/geopriv10/basicPolicy.xsd", "basicPolicy.xsd")
fetch("https://www.iana.org/assignments/xml-registry/schema/pidf/geopriv10/civicAddr.xsd", "civicAddr.xsd")

rfc3863 = urllib.request.urlopen("https://www.rfc-editor.org/rfc/rfc3863.txt", timeout=45).read().decode("utf-8")
m = re.search(r'(<xs:schema targetNamespace="urn:ietf:params:xml:ns:pidf".*?</xs:schema>)', rfc3863, re.S)
if not m:
    raise RuntimeError("RFC 3863 PIDF schema not found")
pidf_raw = re.sub(r'\n[^\n]*\[Page \d+\]\s*\x0c\n[^\n]*\n', '\n', m.group(1))
with open(os.path.join(dest, "pidf.xsd"), "w", encoding="utf-8") as f:
    f.write('<?xml version="1.0" encoding="UTF-8"?>\n' + pidf_raw + '\n')

# 2. OGC GML 3.1.1 base schemas (recursive imports, rewritten for offline --nonet)
gml_base = "https://schemas.opengis.net/gml/3.1.1/base/"
need = ["gml.xsd"]
seen = set()
while need:
    item = need.pop(0)
    if item in seen:
        continue
    seen.add(item)
    if item.startswith("http://") or item.startswith("https://"):
        url = item
        rel = os.path.join("gml", os.path.basename(item))
    elif "smil/" in item:
        url = "https://schemas.opengis.net/gml/3.1.1/smil/" + os.path.basename(item)
        rel = os.path.join("gml", os.path.basename(item))
    elif item == "smil20-language.xsd":
        url = "https://schemas.opengis.net/gml/3.1.1/smil/smil20-language.xsd"
        rel = os.path.join("gml", item)
    else:
        url = gml_base + item
        rel = os.path.join("gml", item)
    fetch(url, rel)
    text = open(os.path.join(dest, rel), encoding="utf-8").read()
    for loc in re.findall(r'schemaLocation="([^"]+)"', text):
        if loc not in seen:
            need.append(loc)

# Rewrite external schemaLocations to local files so xmllint runs strictly offline (--nonet).
for p in glob.glob(os.path.join(dest, "*.xsd")) + glob.glob(os.path.join(dest, "gml", "*.xsd")):
    s = open(p, encoding="utf-8").read()
    s = re.sub(
        r'schemaLocation="([^"]+)"',
        lambda m: f'schemaLocation="{os.path.basename(m.group(1))}"'
        if m.group(1).startswith(("http://", "https://", "../"))
        else m.group(0),
        s,
    )
    s = s.replace(
        '"urn:ietf:params:xml:ns:pidf:geopriv10:basicPolicy" />',
        '"urn:ietf:params:xml:ns:pidf:geopriv10:basicPolicy" schemaLocation="basicPolicy.xsd"/>',
    )
    with open(p, "w", encoding="utf-8") as f:
        f.write(s)

with open(os.path.join(dest, "pidflo-all.xsd"), "w", encoding="utf-8") as f:
    f.write('''<?xml version="1.0" encoding="UTF-8"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <xs:import namespace="urn:ietf:params:xml:ns:pidf" schemaLocation="pidf.xsd"/>
  <xs:import namespace="urn:ietf:params:xml:ns:pidf:data-model" schemaLocation="data-model.xsd"/>
  <xs:import namespace="urn:ietf:params:xml:ns:pidf:geopriv10" schemaLocation="geopriv10.xsd"/>
  <xs:import namespace="urn:ietf:params:xml:ns:pidf:geopriv10:basicPolicy" schemaLocation="basicPolicy.xsd"/>
  <xs:import namespace="urn:ietf:params:xml:ns:pidf:geopriv10:civicAddr" schemaLocation="civicAddr.xsd"/>
  <xs:import namespace="http://www.opengis.net/gml" schemaLocation="gml/gml.xsd"/>
</xs:schema>
''')
PY
fi

python3 - "${dest}/pidflo-all.xsd" "$@" <<'PY'
import json, os, subprocess, sys, tempfile

xsd = sys.argv[1]
files = sys.argv[2:]
checked = 0
failed = 0

for path in files:
    doc = json.load(open(path, encoding="utf-8"))
    for idx, loc in enumerate(doc.get("locationComponent", [])):
        for field in ("locationByValue", "crossStreetByValue", "intersectingStreetByValue"):
            val = loc.get(field)
            if not val:
                continue
            items = val if isinstance(val, list) else [val]
            for j, xml in enumerate(items):
                checked += 1
                with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-8") as tf:
                    tf.write(xml)
                    tmp = tf.name
                try:
                    proc = subprocess.run(
                        ["xmllint", "--nonet", "--noout", "--schema", xsd, tmp],
                        capture_output=True,
                        text=True,
                    )
                    if proc.returncode != 0:
                        failed += 1
                        errs = [
                            line for line in proc.stderr.splitlines()
                            if "Skipping import" not in line
                        ]
                        print(f"FAIL {path} locationComponent[{idx}].{field}[{j}]:", file=sys.stderr)
                        for line in errs:
                            print(f"  {line}", file=sys.stderr)
                finally:
                    os.unlink(tmp)

print(f"Validated {checked} PIDF-LO document(s) across {len(files)} EIDO file(s): {failed} failure(s)")
sys.exit(1 if failed else 0)
PY
