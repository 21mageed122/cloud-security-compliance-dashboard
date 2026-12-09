"""Assess two normalized cloud evidence snapshots and render an offline dashboard."""
import argparse
import html
import json
from pathlib import Path
import sys

# key, expected setting, severity, action
POLICY = {
    "aws.s3": [
        ("block_public_acls", True, "high", "Enable BlockPublicAcls on the bucket."),
        ("ignore_public_acls", True, "high", "Enable IgnorePublicAcls on the bucket."),
        ("block_public_policy", True, "high", "Enable BlockPublicPolicy on the bucket."),
        ("restrict_public_buckets", True, "high", "Enable RestrictPublicBuckets on the bucket."),
    ],
    "azure.storage": [
        ("allow_blob_public_access", False, "high", "Disable anonymous blob access at the account."),
        ("https_only", True, "high", "Require secure transfer on the storage account."),
        ("minimum_tls", "TLS1_2", "medium", "Set the storage account minimum TLS version to TLS 1.2."),
    ],
}


def load_snapshot(path):
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("schema") != "cloud-evidence/v1":
        raise ValueError(f"{path}: expected cloud-evidence/v1")
    resources = data.get("resources")
    if not isinstance(resources, list):
        raise ValueError(f"{path}: resources must be a list")
    index = {}
    for item in resources:
        if not isinstance(item, dict):
            raise ValueError("Each resource must be an object")
        key = tuple(item.get(k) for k in ("kind", "scope", "id"))
        if not all(isinstance(x, str) and x.strip() for x in key) or key[0] not in POLICY:
            raise ValueError(f"Unsupported resource identity: {key}")
        if key in index or not isinstance(item.get("settings"), dict):
            raise ValueError(f"Duplicate identity or invalid settings: {key}")
        index[key] = item["settings"]
    return index


def assess(snapshot):
    rows = {}
    for identity, settings in snapshot.items():
        for field, expected, severity, action in POLICY[identity[0]]:
            value = settings.get(field)
            valid = type(value) is type(expected)
            if field == "minimum_tls":
                valid = value in ("TLS1_0", "TLS1_1", "TLS1_2")
            status = ("pass" if value == expected else "fail") if valid else "unknown"
            rows[identity + (field,)] = dict(status=status, observed=value, expected=expected,
                                             severity=severity, action=action)
    return rows


def compare(before, after):
    result = []
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        previous = old["status"] if old else "absent"
        current = new["status"] if new else "absent"
        if old is None:
            change = "added"
        elif new is None:
            change = "removed"
        elif current == previous:
            change = "unchanged"
        elif previous == "pass" and current == "fail":
            change = "regressed"
        elif previous == "fail" and current == "pass":
            change = "remediated"
        else:
            change = "evidence changed"
        result.append(dict(zip(("kind", "scope", "id", "control"), key)) |
                      dict(previous=previous, current=current, change=change, before=old, after=new))
    return result


def render(rows):
    def esc(value):
        return html.escape(str(value), quote=True)

    cards = "".join(f"<article><b>{sum(r['current']==s for r in rows)}</b>{s.title()}</article>"
                    for s in ("pass", "fail", "unknown"))
    body = []
    for row in rows:
        item = row["after"] or row["before"]
        cells = [row["kind"], row["scope"], row["id"], row["control"], row["previous"],
                 row["current"], row["change"], json.dumps(row["after"]["observed"]) if row["after"] else "—",
                 item["action"] if row["current"] == "fail" else ""]
        body.append(f'<tr data-state="{row["current"]}">' + "".join(f"<td>{esc(x)}</td>" for x in cells) + "</tr>")
    return ("""<!doctype html><html lang="en"><meta charset="utf-8"><title>Cloud posture review</title>
<style>
*{box-sizing:border-box}body{font:16px/1.45 "Segoe UI",Arial,sans-serif;color:#20374b;background:#f3f6fa;margin:0;padding:32px}
h1{color:white;background:#12334b;margin:0;padding:23px 26px;font-size:32px;border-radius:12px;border-left:7px solid #30bba0}
section{display:flex;gap:14px;margin:18px 0}article{background:white;border:1px solid #cbd9e1;border-top:4px solid #228273;border-radius:8px;padding:10px 20px;min-width:135px}
article:nth-child(2){border-top-color:#c85635}article:nth-child(3){border-top-color:#8d7131}b{display:block;font-size:28px}
label{display:block;font-weight:600;margin:18px 0 12px}select{font:inherit;color:#163851;background:white;padding:5px 14px;border:1px solid #9db4c1;border-radius:5px}
main{overflow:auto;border:1px solid #c7d6df;border-radius:8px;background:white}table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:12px 9px;text-align:left;border-bottom:1px solid #dbe4ea}
th{background:#203e51;color:white;font-weight:600}tr[data-state=fail]{background:#fff2eb}tr[data-state=unknown]{background:#fff9e6}
</style><h1>Cloud posture review</h1><section>""" + cards +
            """</section><label>Current control state <select id="filter"><option value="">All</option>
<option>fail</option><option>unknown</option><option>pass</option><option>absent</option></select></label><main>
<table><thead><tr>""" + "".join(f"<th>{x}</th>" for x in
            ("Service","Scope","Resource","Control","Before","Now","Change","Observed","Remediation")) +
            "</tr></thead><tbody>" + "".join(body) + """</tbody></table></main><script>
document.querySelector('select').onchange=function(){for(const r of document.querySelectorAll('tbody tr'))
r.hidden=!!this.value && r.dataset.state!==this.value}</script></html>""")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("baseline", type=Path)
    cli.add_argument("current", type=Path)
    cli.add_argument("--out", type=Path, required=True)
    cli.add_argument("--fail-on-regression", action="store_true")
    args = cli.parse_args()
    try:
        rows = compare(assess(load_snapshot(args.baseline)), assess(load_snapshot(args.current)))
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "findings.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
        (args.out / "index.html").write_text(render(rows), encoding="utf-8")
    except (ValueError, OSError) as exc:
        cli.exit(2, f"Assessment failed: {exc}\n")
    print(f"{len(rows)} control comparisons; {sum(r['change']=='regressed' for r in rows)} regressions")
    sys.exit(int(args.fail_on_regression and any(r["change"] == "regressed" for r in rows)))
