"""Convert saved AWS CLI or Azure CLI JSON to dashboard evidence."""
import argparse
import json
from pathlib import Path

FIELDS = {
    "aws.s3": dict(BlockPublicAcls="block_public_acls", IgnorePublicAcls="ignore_public_acls",
                   BlockPublicPolicy="block_public_policy", RestrictPublicBuckets="restrict_public_buckets"),
    "azure.storage": dict(allowBlobPublicAccess="allow_blob_public_access", enableHttpsTrafficOnly="https_only",
                          minimumTlsVersion="minimum_tls"),
}


def convert(manifest):
    entries = json.loads(manifest.read_text(encoding="utf-8-sig"))
    resources = []
    identities = set()
    for entry in entries:
        kind, scope = entry["kind"], entry["scope"]
        raw = json.loads((manifest.parent / entry["file"]).read_text(encoding="utf-8-sig"))
        if kind == "aws.s3":
            resource_id = entry["id"]
            properties = raw.get("PublicAccessBlockConfiguration", {})
        elif kind == "azure.storage":
            resource_id = raw["id"]
            properties = raw
        else:
            raise ValueError(f"Unsupported kind: {kind}")
        identity = kind, scope, resource_id
        if identity in identities or not all(isinstance(x, str) and x.strip() for x in identity):
            raise ValueError("Duplicate or incomplete identity")
        identities.add(identity)
        settings = {dest: properties[src] for src, dest in FIELDS[kind].items() if src in properties}
        resources.append(dict(kind=kind, scope=scope, id=resource_id, settings=settings))
    return dict(schema="cloud-evidence/v1", resources=resources)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest", type=Path)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    try:
        data = convert(args.manifest)
        args.out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        p.exit(2, f"Import failed: {exc}\n")
