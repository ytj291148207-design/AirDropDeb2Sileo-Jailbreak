#!/usr/bin/env bash
# Repack a rootless (iphoneos-arm64, /var/jb) deb as roothide
# (iphoneos-arm64e, jbroot-relative). Same approach as ScrollshotCC's
# roothide-repack.sh, trimmed to this tweak's single dylib.
set -euo pipefail
src="${1:?usage: roothide-repack.sh rootless.deb roothide.deb}"
dst="${2:?usage: roothide-repack.sh rootless.deb roothide.deb}"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT

dpkg-deb -R "$src" "$root"
if [[ -d "$root/var/jb" ]]; then
    cp -a "$root/var/jb/." "$root/"
    rm -rf "$root/var"
fi

if [[ -d "$root/Library/MobileSubstrate/DynamicLibraries" ]]; then
    for dylib in "$root/Library/MobileSubstrate/DynamicLibraries/"*.dylib; do
        [[ -f "$dylib" ]] || continue
        base="$(basename "$dylib")"
        install_name_tool -id "@loader_path/.jbroot/Library/MobileSubstrate/DynamicLibraries/$base" "$dylib"
        if command -v ldid >/dev/null 2>&1; then ldid -S "$dylib" || true; fi
    done
fi

sed -i.bak -e 's/^Architecture:.*/Architecture: iphoneos-arm64e/' -e 's|file:///var/jb/|file:///|' "$root/DEBIAN/control"
rm -f "$root/DEBIAN/control.bak"
mkdir -p "$(dirname "$dst")"
dpkg-deb -Zgzip --root-owner-group -b "$root" "$dst"
