#!/usr/bin/env python3
"""Generate <prefix>/ssmm/manifest from `use-<app>=1` tags on overlay parameters.

Overlay parameters are auto-discovered via the Resource Groups Tagging API: any
SSM parameter under the prefix that carries a `use-<app>=1` tag is registered
for `<app>`. The default is a dry-run; pass --apply to write SSM.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

MAX_STANDARD_BYTES = 4096


def aws(*args: str) -> str:
    return subprocess.check_output(["aws", *args], text=True)


def discover(prefix: str) -> dict[str, set[str]]:
    apps: dict[str, set[str]] = {}
    # Without --resources-per-page the AWS CLI auto-paginates the full list.
    page = json.loads(
        subprocess.check_output(
            [
                "aws",
                "resourcegroupstaggingapi",
                "get-resources",
                "--resource-type-filters",
                "ssm:parameter",
                "--output",
                "json",
            ],
            text=True,
        )
    )
    for item in page.get("ResourceTagMappingList", []):
        arn = item.get("ResourceARN", "")
        if ":parameter" not in arn:
            continue
        name = arn.split(":parameter", 1)[1]
        if not name.startswith(f"{prefix}/"):
            continue
        matched = [
            tag.get("Key", "")[4:]
            for tag in item.get("Tags", [])
            if tag.get("Key", "").startswith("use-") and tag.get("Value") == "1"
        ]
        if not matched:
            continue
        rest = name[len(prefix) + 1 :]
        parts = rest.split("/")
        if len(parts) != 2 or not all(parts) or parts[0] == "shared":
            print(f"skip (bad shape): {name}", file=sys.stderr)
            continue
        for app in matched:
            apps.setdefault(app, set()).add(name)
    return apps


def fetch_existing(param_name: str) -> str | None:
    proc = subprocess.run(
        ["aws", "ssm", "get-parameter", "--name", param_name, "--query", "Parameter.Value", "--output", "text"],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return proc.stdout.strip()
    if "ParameterNotFound" in proc.stderr:
        return None
    raise SystemExit(f"failed to read {param_name}: {proc.stderr.strip()}")


def diff(old: dict[str, set[str]], new: dict[str, set[str]]) -> list[str]:
    lines: list[str] = []
    for app in sorted(set(old) | set(new)):
        before, after = old.get(app, set()), new.get(app, set())
        for name in sorted(after - before):
            lines.append(f"+ {app}: {name}")
        for name in sorted(before - after):
            lines.append(f"- {app}: {name}")
    return lines


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--prefix",
        default=os.environ.get("SSMM_PREFIX_ROOT", "/amu-revo"),
        help="SSM root prefix (default: $SSMM_PREFIX_ROOT or /amu-revo)",
    )
    parser.add_argument("--apply", action="store_true", help="write the manifest to SSM (default: dry-run)")
    parser.add_argument(
        "--force",
        action="store_true",
        help="allow removing apps/parameters or writing an empty manifest",
    )
    args = parser.parse_args()

    prefix = args.prefix.rstrip("/")
    param_name = f"{prefix}/ssmm/manifest"
    new_apps = discover(prefix)
    old_body = fetch_existing(param_name)
    old_apps: dict[str, set[str]] = {}
    if old_body:
        try:
            old_apps = {k: set(v) for k, v in json.loads(old_body).get("apps", {}).items()}
        except json.JSONDecodeError:
            print("warning: existing manifest is not valid JSON; treating as empty", file=sys.stderr)

    changes = diff(old_apps, new_apps)
    for line in changes:
        print(line)
    if not changes:
        print("no changes")
        return

    destructive = not new_apps or any(not set(v) <= new_apps.get(k, set()) for k, v in old_apps.items()) or any(k not in new_apps for k in old_apps)
    if destructive and not args.force:
        raise SystemExit("aborting: changes remove apps/parameters (or result is empty). Re-run with --force if intended.")

    manifest = {"apps": {app: sorted(paths) for app, paths in sorted(new_apps.items())}}
    body = json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
    if len(body.encode("utf-8")) > MAX_STANDARD_BYTES:
        raise SystemExit(
            f"aborting: manifest is {len(body.encode('utf-8'))} bytes (> {MAX_STANDARD_BYTES} Standard tier limit)"
        )

    print(f"manifest: {len(manifest['apps'])} apps, {len(body.encode('utf-8'))} bytes")
    if not args.apply:
        print("dry-run: pass --apply to write SSM")
        return

    cmd = ["aws", "ssm", "put-parameter", "--name", param_name, "--type", "String", "--value", body]
    if old_body is not None:
        cmd.append("--overwrite")
    else:
        cmd += ["--tags", "Key=app,Value=ssmm"]
    subprocess.run(cmd, check=True)
    print(f"wrote {param_name}", file=sys.stderr)


if __name__ == "__main__":
    main()
