#!/usr/bin/env python3
"""Generate <prefix>/ssmm/manifest from `use-<app>=1` tags on overlay parameters.

Overlay parameters live in dedicated namespaces (e.g. /amu-revo/slack-bot-a/...).
Each `use-<app>=1` tag registers the parameter for `<app>` in the manifest.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

DEFAULT_NAMESPACES = [
    "master-db-scoped",
    "slack-hub",
    "slack-bot-a",
    "slack-bot-b",
    "slack-bot-c",
    "slack-bot-d",
    "slack-bot-e",
    "slack-error-channel",
    "slack-webhook-a",
    "slack-webhook-c",
    "slack-team-webhook",
    "slack-webhook-form-error",
    "google-sa",
    "google-masayoshi",
    "sales-inquiry-bot",
    "kintone-5692",
    "kintone-772",
]


def aws(*args: str) -> str:
    return subprocess.check_output(["aws", "ssm", *args], text=True)


def build_manifest(prefix: str, namespaces: list[str]) -> dict[str, dict[str, list[str]]]:
    apps: dict[str, set[str]] = {}
    for ns in namespaces:
        names = aws(
            "get-parameters-by-path",
            "--path",
            f"{prefix}/{ns}",
            "--query",
            "Parameters[].Name",
            "--output",
            "text",
        ).split()
        for name in names:
            tags = json.loads(
                aws(
                    "list-tags-for-resource",
                    "--resource-type",
                    "Parameter",
                    "--resource-id",
                    name,
                    "--query",
                    "TagList",
                    "--output",
                    "json",
                )
            )
            for tag in tags:
                if tag["Key"].startswith("use-") and tag["Value"] == "1":
                    apps.setdefault(tag["Key"][len("use-"):], set()).add(name)
    return {"apps": {app: sorted(paths) for app, paths in sorted(apps.items())}}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--prefix",
        default=os.environ.get("SSMM_PREFIX_ROOT", "/amu-revo"),
        help="SSM root prefix (default: $SSMM_PREFIX_ROOT or /amu-revo)",
    )
    parser.add_argument(
        "--namespace",
        action="append",
        dest="namespaces",
        help="overlay namespace under prefix (repeatable; defaults to the standard list)",
    )
    parser.add_argument("--dry-run", action="store_true", help="print JSON and do not write SSM")
    args = parser.parse_args()

    namespaces = args.namespaces or DEFAULT_NAMESPACES
    manifest = build_manifest(args.prefix.rstrip("/"), namespaces)
    body = json.dumps(manifest, ensure_ascii=False, separators=(",", ":"))
    param_name = f"{args.prefix.rstrip('/')}/ssmm/manifest"

    if args.dry_run:
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
        return

    exists = subprocess.run(
        ["aws", "ssm", "get-parameter", "--name", param_name],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0
    cmd = ["aws", "ssm", "put-parameter", "--name", param_name, "--type", "String", "--value", body]
    if exists:
        cmd.append("--overwrite")
    else:
        cmd += ["--tags", "Key=app,Value=ssmm"]
    subprocess.run(cmd, check=True)
    print(f"wrote {param_name}: {len(manifest['apps'])} apps, {len(body)} bytes", file=sys.stderr)


if __name__ == "__main__":
    main()
