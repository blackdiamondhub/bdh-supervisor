#!/usr/bin/env bash
# The dependency audit as a gate, for build.yml and promote.yml:
#
#   scripts/audit_gate.sh <bdh-sdk checkout> <lock> <app> <warn|fail> <context>
#
# Runs <bdh-sdk checkout>/builder/audit.sh (the scanner the workflow pins, at
# SDK_REF / v0, never an app's own sdk_ref). warn never fails, whatever
# audit.sh exits with (a finding, an unusable scan, a failed install). fail
# fails on any non-zero exit and on a missing scanner. Same rules as bdh-sdk's
# bdh_audit_gate in app-ci.yml and app-release.yml.
set -uo pipefail
sdk=$1 lock=$2 app=$3 mode=$4 context=$5
case "$mode" in
  warn|fail) ;;
  *) echo "::error title=Dependency audit::audit mode must be warn or fail, not '$mode'"; exit 1 ;;
esac
if [ ! -f "$sdk/builder/audit.sh" ]; then
  if [ "$mode" = fail ]; then
    echo "::error title=Dependency audit::the pinned bdh-sdk has no builder/audit.sh; nothing can audit in fail mode"
    exit 1
  fi
  echo "::warning title=Dependency audit::the pinned bdh-sdk has no builder/audit.sh; not audited (warn mode)"
  exit 0
fi
rc=0
bash "$sdk/builder/audit.sh" "$lock" "$app" "$mode" "$context" || rc=$?
if [ "$rc" -eq 0 ]; then
  exit 0
fi
if [ "$mode" = fail ]; then
  echo "::error title=Dependency audit::audit.sh exited $rc in fail mode"
  exit 1
fi
echo "::warning title=Dependency audit::audit.sh exited $rc; not blocking (warn mode)"
exit 0
