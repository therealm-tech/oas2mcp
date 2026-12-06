#!/usr/bin/env bash
# Render the chart and check the selector labels: `app.kubernetes.io/name` must
# not follow the release name, or a parent chart's pods share the selector.
set -euo pipefail

chart=charts/oas2mcp
values=$chart/values-lint.yaml

render() {
  helm template "$@" "$chart" -f "$values" --show-only templates/oas2mcp/deployment.yaml
}

expect() {
  local label=$1 want=$2 got=$3
  [ "$got" = "$want" ] || { echo "FAIL: $label: want '$want', got '$got'" >&2; exit 1; }
}

selector_name() {
  sed -n '/^  selector:/,/^  template:/p' | sed -n 's/^ *app.kubernetes.io\/name: //p'
}

expect "name ignores the release name" oas2mcp "$(render radinage | selector_name)"
expect "nameOverride is used" custom "$(render radinage --set oas2mcp.nameOverride=custom | selector_name)"
echo "chart render tests passed"
