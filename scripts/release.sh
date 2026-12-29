#!/usr/bin/env bash
# Cut a release: bump the version files, commit, tag, then ask before pushing.
# The `release` workflow publishes from the `vX.Y.Z` tag, the `chart` workflow
# from the `chart-X.Y.Z` tag; the app and the chart version independently.
set -euo pipefail

readonly BRANCH="main"
readonly MANIFEST="Cargo.toml"
readonly CHART="charts/oas2mcp/Chart.yaml"
readonly CHART_INSTALL_DOCS=(
    "README.md"
    "docs/src/content/docs/guides/kubernetes.md"
)

tmpfile=""
trap 'rm -f "$tmpfile"' EXIT

usage() {
    cat <<'EOF'
Usage:
  scripts/release.sh app   (<version> | --major | --minor | --patch) [--dry-run]
  scripts/release.sh chart (<version> | --major | --minor | --patch)
                           [--app-version <version>] [--dry-run]

Cut one oas2mcp release: bump the version files, commit, tag, then ask before
pushing.

Artefacts:
  app                      Bumps Cargo.toml and Cargo.lock, tags `vX.Y.Z`.
  chart                    Bumps `version` and `appVersion` in Chart.yaml,
                           regenerates the chart README, pins the `helm install`
                           commands of the docs (stable versions only) and tags
                           `chart-X.Y.Z`.

Version, exactly one of:
  <version>                SemVer, prerelease allowed.
  --major|--minor|--patch  Increment the artefact's committed version. Refused
                           on a prerelease: give the version instead.

Options:
  --app-version <version>  `chart` only: point `appVersion` at this released
                           `vX.Y.Z` instead of the latest stable one.
  --dry-run                Print what would change, then stop.
  -h, --help               Show this help.

Without a terminal, or on any answer but `y`, nothing is pushed and the push
command is printed instead.

Examples:
  scripts/release.sh app --minor
  scripts/release.sh app 2.0.0-rc1 --dry-run
  scripts/release.sh chart --patch                 # appVersion = latest vX.Y.Z
  scripts/release.sh chart 1.4.0 --app-version 1.1.1
EOF
}

info() {
    printf '\033[1;34m==>\033[0m %s\n' "$*"
}

die() {
    printf '\033[1;31merror:\033[0m %s\n' "$*" >&2
    exit 1
}

die_usage() {
    usage >&2
    die "$@"
}

require_semver() {
    grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' <<<"$1" ||
        die "not a SemVer version: $1"
}

require_tag_absent() {
    local tag="$1"

    if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
        die "tag $tag already exists locally"
    fi
    if git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null 2>&1; then
        die "tag $tag already exists on origin"
    fi
}

require_command() {
    command -v "$1" >/dev/null || die "$1 is not on PATH; run \`mise install\`"
}

# Prints `$1` with its `$2` component (major, minor or patch) incremented.
bumped() {
    local current="$1" part="$2" major minor patch

    [[ "$current" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] ||
        die "--$part needs a stable committed version, not $current; give the version instead"
    IFS=. read -r major minor patch <<<"$current"
    case "$part" in
        major) printf '%s' "$((major + 1)).0.0" ;;
        minor) printf '%s' "$major.$((minor + 1)).0" ;;
        patch) printf '%s' "$major.$minor.$((patch + 1))" ;;
    esac
}

# Not `sed -i`: the in-place flag takes an argument on BSD sed and none on GNU
# sed, so there is no portable spelling.
rewrite() {
    local file="$1" script="$2"

    tmpfile="$(mktemp)"
    sed "$script" "$file" >"$tmpfile"
    cat "$tmpfile" >"$file"
    rm -f "$tmpfile"
    tmpfile=""
}

# The `[package]` section only: dependencies further down have a `version` too.
manifest_version() {
    sed -n '/^\[package\]/,/^\[/{s/^version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p;}' "$MANIFEST"
}

chart_version() {
    sed -n 's/^version:[[:space:]]*"\{0,1\}\([^"[:space:]]*\)"\{0,1\}.*/\1/p' "$CHART"
}

chart_app_version() {
    sed -n 's/^appVersion:[[:space:]]*"\{0,1\}\([^"[:space:]]*\)"\{0,1\}.*/\1/p' "$CHART"
}

set_chart_version() {
    rewrite "$CHART" 's/^version:.*/version: '"$1"'/'
}

set_chart_app_version() {
    rewrite "$CHART" 's/^appVersion:.*/appVersion: "'"$1"'"/'
}

set_chart_install_version() {
    local file

    for file in "${CHART_INSTALL_DOCS[@]}"; do
        rewrite "$file" 's|\(oci://ghcr\.io/therealm-tech/charts/oas2mcp --version \)[^[:space:]]*|\1'"$1"'|g'
        grep -qF "oci://ghcr.io/therealm-tech/charts/oas2mcp --version $1" "$file" ||
            die "failed to write the chart version to $file"
    done
}

# A loop, not `grep | head`: under `pipefail` a grep matching nothing fails
# the substitution, and `set -e` kills the script without a message.
latest_app_version() {
    local tag

    while IFS= read -r tag; do
        # appVersion must name a stable image; rc tags are skipped.
        if grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' <<<"$tag"; then
            printf '%s' "${tag#v}"
            return 0
        fi
    done <<<"$(git tag --list 'v*' --sort=-v:refname)"
}

release_app() {
    local current="$1" version="$2"

    [ "$current" != "$version" ] || return 0
    info "bumping $MANIFEST from $current to $version"
    cargo set-version --package oas2mcp "$version"
    [ "$(manifest_version)" = "$version" ] || die "failed to write the version to $MANIFEST"
}

release_chart() {
    local current="$1" version="$2" current_app="$3" app_target="$4"

    if [ "$current" != "$version" ]; then
        info "bumping $CHART from $current to $version"
        set_chart_version "$version"
        [ "$(chart_version)" = "$version" ] || die "failed to write the version to $CHART"
    fi

    if [ "$current_app" != "$app_target" ]; then
        info "pointing appVersion at $app_target"
        set_chart_app_version "$app_target"
        [ "$(chart_app_version)" = "$app_target" ] || die "failed to write appVersion to $CHART"
    fi

    # An rc must not become what the docs tell people to install.
    if [[ "$version" != *-* ]]; then
        info "pinning the install commands to chart $version"
        set_chart_install_version "$version"
    fi

    info "regenerating the chart README"
    helm-docs --chart-search-root=charts
}

main() {
    local artefact="" version="" bump="" app_version="" dry_run=false

    case "${1:-}" in
        app | chart)
            artefact="$1"
            shift
            ;;
        -h | --help)
            usage
            return 0
            ;;
        "") die_usage "name the artefact to release: app or chart" ;;
        *) die_usage "unknown artefact: $1 (expected app or chart)" ;;
    esac

    while [ $# -gt 0 ]; do
        case "$1" in
            --major | --minor | --patch)
                [ -z "$bump" ] || die_usage "give a single bump flag, not --$bump and $1"
                bump="${1#--}"
                ;;
            --app-version)
                [ $# -ge 2 ] || die_usage "--app-version needs a version"
                app_version="$2"
                shift
                ;;
            --app-version=*) app_version="${1#--app-version=}" ;;
            --dry-run) dry_run=true ;;
            -h | --help)
                usage
                return 0
                ;;
            -*) die_usage "unknown option: $1" ;;
            *)
                [ -z "$version" ] || die_usage "unexpected argument: $1"
                version="$1"
                ;;
        esac
        shift
    done

    if [ -n "$version" ] && [ -n "$bump" ]; then
        die_usage "give either a version or --$bump, not both"
    fi
    if [ -z "$version" ] && [ -z "$bump" ]; then
        die_usage "give a version, --major, --minor or --patch"
    fi
    [ -z "$version" ] || require_semver "$version"
    if [ -n "$app_version" ]; then
        [ "$artefact" = chart ] || die_usage "--app-version only applies to chart"
        require_semver "$app_version"
    fi

    cd "$(git rev-parse --show-toplevel)"

    case "$artefact" in
        app)
            require_command cargo
            require_command cargo-set-version
            ;;
        chart) require_command helm-docs ;;
    esac

    # A dirty tree would smuggle unrelated changes into the release commit.
    [ -z "$(git status --porcelain)" ] || die "the working tree is not clean"

    local current_branch
    current_branch="$(git rev-parse --abbrev-ref HEAD)"
    [ "$current_branch" = "$BRANCH" ] || die "not on $BRANCH (on $current_branch)"

    info "fetching origin"
    git fetch --quiet --tags origin "$BRANCH"
    [ "$(git rev-list --count "HEAD..origin/$BRANCH")" -eq 0 ] ||
        die "$BRANCH is behind origin/$BRANCH; pull first"
    [ "$(git rev-list --count "origin/$BRANCH..HEAD")" -eq 0 ] ||
        die "$BRANCH has commits origin/$BRANCH lacks; land them through a pull request first"

    local file current tag_prefix subject_prefix
    case "$artefact" in
        app)
            file="$MANIFEST"
            current="$(manifest_version)"
            tag_prefix="v"
            subject_prefix="release v"
            ;;
        chart)
            file="$CHART"
            current="$(chart_version)"
            tag_prefix="chart-"
            subject_prefix="release chart "
            ;;
    esac
    [ -n "$current" ] || die "could not read the version from $file"

    if [ -n "$bump" ]; then
        version="$(bumped "$current" "$bump")"
    fi
    local tag="$tag_prefix$version" subject="$subject_prefix$version"
    require_tag_absent "$tag"

    local current_app="" app_target="$app_version"
    if [ "$artefact" = chart ]; then
        current_app="$(chart_app_version)"
        if [ -n "$app_target" ]; then
            git rev-parse -q --verify "refs/tags/v$app_target" >/dev/null ||
                die "--app-version $app_target: no v$app_target tag; release the app first"
        else
            app_target="$(latest_app_version)"
            [ -n "$app_target" ] ||
                die "no vX.Y.Z tag to take appVersion from; release the app first"
        fi
    fi

    if [ "$dry_run" = true ]; then
        info "$artefact: $file version $current -> $version"
        if [ "$artefact" = chart ]; then
            info "$CHART: appVersion $current_app -> $app_target"
            if [[ "$version" != *-* ]]; then
                info "helm install commands: --version $version"
            fi
        fi
        info "commit: $subject"
        info "tag: $tag"
        info "dry run: nothing changed"
        return 0
    fi

    case "$artefact" in
        app) release_app "$current" "$version" ;;
        chart) release_chart "$current" "$version" "$current_app" "$app_target" ;;
    esac

    if [ -n "$(git status --porcelain)" ]; then
        info "committing: $subject"
        git add --all -- "$MANIFEST" Cargo.lock charts "${CHART_INSTALL_DOCS[@]}"
        git commit --quiet --message "$subject"
    fi

    info "tagging $tag"
    git tag --annotate "$tag" --message "$tag"

    local push=(git push --atomic origin "$BRANCH" "$tag")
    local reply=""
    if [ -t 0 ]; then
        printf 'push %s and %s to origin? this publishes the release. [y/N] ' "$BRANCH" "$tag"
        read -r reply || reply=""
    else
        info "no terminal to ask on"
    fi

    case "$reply" in
        y | Y | yes | YES) ;;
        *)
            info "not pushed; the commit and tag stay local. Publish with:"
            printf '  %s\n' "${push[*]}"
            return 0
            ;;
    esac

    info "pushing $BRANCH and $tag"
    "${push[@]}"
    info "pushed $tag; the $([ "$artefact" = app ] && echo release || echo chart) workflow publishes from it"
}

main "$@"
