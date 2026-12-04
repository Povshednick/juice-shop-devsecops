import hashlib
import json
import os
import re
import sys

KEEP = (
    "SourceMetadata", "SourceID", "SourceType", "SourceName",
    "DetectorType", "DetectorName", "DetectorDescription", "DecoderName",
    "Verified", "VerificationFromCache", "ExtraData", "StructuredData",
)
MARKER = "[removed by pipeline]"
NOREPLY = "@users.noreply.github.com"


def fail(message):
    # The message must never contain secret values or e-mail addresses.
    print("sanitize: FAILED:", message, file=sys.stderr)
    sys.exit(1)


def secret_strings(d):
    values = [d.get("Raw"), d.get("RawV2"), d.get("Redacted")]
    parts = d.get("SecretParts")
    if isinstance(parts, dict):
        values.extend(parts.values())
    return [v for v in values if isinstance(v, str)]


def main():
    src, dst = sys.argv[1], sys.argv[2]
    if os.path.exists(dst):
        os.remove(dst)
    records = []
    windows = set()
    with open(src, encoding="utf-8") as fin:
        for number, line in enumerate(fin, 1):
            if not line.strip():
                continue
            d = json.loads(line)
            git = d.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
            if NOREPLY not in str(git.get("email", "")):
                fail("record %d: author e-mail is not a noreply address" % number)
            for text in secret_strings(d):
                for token in re.findall(r"[A-Za-z0-9+/]{12,}", text):
                    windows.update(token[i:i + 12] for i in range(len(token) - 11))
            out = {k: d[k] for k in KEEP if k in d}
            secret = (d.get("Raw") or "") + (d.get("RawV2") or "")
            out["Raw"] = hashlib.sha256(secret.encode("utf-8")).hexdigest() if secret else ""
            out["Redacted"] = MARKER
            records.append(out)
    text = "".join(json.dumps(r) + "\n" for r in records)
    leaked = sum(1 for w in windows if w in text)
    if leaked:
        fail("%d secret fragments found in the sanitized output" % leaked)
    with open(dst, "w", encoding="utf-8") as fout:
        fout.write(text)
    print("records:", len(records), "| fragments checked:", len(windows))


main()
