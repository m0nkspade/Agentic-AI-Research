#!/bin/sh
# Copy labels/ and the dataset card into a staging folder for a Hugging Face upload,
# then scan every staged file for credential-looking values. Uploads nothing.
#   Utils/labeling/hf/stage.sh STAGING_DIR
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
OUT=${1:?usage: stage.sh STAGING_DIR}
if grep -q '{{LABELER}}' "$HERE/README.md"; then
  echo "Fill in {{LABELER}} in $HERE/README.md first." >&2; exit 1
fi
rm -rf "$OUT"; mkdir -p "$OUT"
cp "$REPO"/labels/* "$OUT"/
cp "$HERE/README.md" "$OUT/README.md"
cd "$REPO/Utils/labeling"
.venv/bin/python - "$OUT" <<'EOF'
import csv, pathlib, re, sys
sys.path.insert(0, ".")
from artex_labels import secrets
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|AccountKey=|SharedAccessSignature|client_secret=|password=", re.I)
bad = 0
for p in sorted(pathlib.Path(sys.argv[1]).iterdir()):
    cells = ([v for r in csv.DictReader(open(p, newline="")) for v in r.values() if v]
             if p.suffix == ".csv" else [p.read_text()])
    # "Run Command" is the one known false positive of secrets.find
    n = sum(1 for v in cells if [x for x in secrets.find(v) if x != "Command"] or JWT.search(v) or KEY.search(v))
    bad += n
    print(f"{p.name:22} {'clean' if not n else f'{n} cells to check'}")
sys.exit(1 if bad else 0)
EOF
echo "Staged in $OUT; scan clean."
