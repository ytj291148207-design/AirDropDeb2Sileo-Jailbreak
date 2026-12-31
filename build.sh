#!/usr/bin/env bash
# Build 隔空投送直达Sileo 1.0.0 rootless + roothide debs.
# Package = two tweak dylibs (DebDirectSB hooks the SpringBoard
# AirDrop prompt, DebDirectSharing hooks sharingd LS entry points).
# No helper app, no desktop icon, no debug log.
set -euo pipefail
umask 022

PROJ="$(cd "$(dirname "$0")" && pwd)"
ENV="$HOME/workspace/.zijiu-env"
export THEOS="$ENV/theos"
export LLVM24_ROOT="$ENV/llvmroot/usr"
export LD_LIBRARY_PATH="$LLVM24_ROOT/lib/x86_64-linux-gnu:$LLVM24_ROOT/lib/llvm-24/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

WORK="$(mktemp -d /tmp/airdrop-deb-sileo.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# --- tweak dylib via Theos (in /tmp copy: workspace perms break packaging)
cp -a "$PROJ/AirDropDeb2Sileo.m" "$PROJ/DebDirectSB.plist" \
      "$PROJ/DebDirectSharing.plist" \
      "$PROJ/Makefile" "$PROJ/control" "$PROJ/tools" "$WORK/"
mkdir -p "$WORK/layout/Library/AirDropDeb2Sileo"
cp "$PROJ/icon.png" "$WORK/layout/Library/AirDropDeb2Sileo/icon.png"
cd "$WORK"
# make package dies on plistutil (libplist missing in this env);
# stage + manual dpkg-deb instead (same as previous build).
# TARGET_CC/CXX/LD are REQUIRED: without them Theos falls back to its
# bundled old clang, whose arm64e slice lacks authenticated ObjC
# relocations and crashes SpringBoard in the constructor on iOS 16
# (2027-01-01 .ips: isEqualToString bad access, subtype 0x2).
PATH="$WORK/tools:$THEOS/toolchain/linux/iphone/bin:$PATH" \
    make stage FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=rootless \
    TARGET_CC="$WORK/tools/clang-wrap.sh" \
    TARGET_CXX="$WORK/tools/clangxx-wrap.sh" \
    TARGET_LD="$WORK/tools/ld64-lld-wrapper.sh" >/dev/null
TWEAK_STAGE="$WORK/.theos/_"
echo "tweak stage: $TWEAK_STAGE"
# Guard: arm64e slice must carry PAC subtype 0x80000002.
python3 - "$TWEAK_STAGE" <<'PY'
import glob, struct, sys
paths = sorted(glob.glob(sys.argv[1] + '/**/DebDirect*.dylib', recursive=True))
assert len(paths) == 2, f'staged dylibs not found: {paths}'
for _p in paths:
    d = open(_p, 'rb').read()
    assert d[:4] == b'\xca\xfe\xba\xbe', 'dylib not fat'
    n, = struct.unpack_from('>I', d, 4)
    subs = [struct.unpack_from('>II', d, 8 + i * 20)[1] for i in range(n)]
    assert 0x80000002 in subs, f'arm64e PAC subtype missing: {[hex(s) for s in subs]}'
    print('dylib slice subtypes OK:', [hex(s) for s in subs])
PY

# --- assemble rootless staging from tweak stage tree
STAGE="$WORK/stage"
cp -a "$TWEAK_STAGE" "$STAGE"
# Theos stage put tweak files at /Library; rootless needs /var/jb prefix.
if [ -d "$STAGE/Library" ] && [ ! -d "$STAGE/var/jb/Library" ]; then
    mkdir -p "$STAGE/var/jb"
    mv "$STAGE/Library" "$STAGE/var/jb/Library"
fi
chmod 644 "$STAGE/var/jb/Library/AirDropDeb2Sileo/icon.png" \
          "$STAGE/var/jb/Library/MobileSubstrate/DynamicLibraries/"DebDirect*.plist
mkdir -p "$STAGE/DEBIAN"
cp "$PROJ/control" "$STAGE/DEBIAN/control"
cp "$PROJ/layout/DEBIAN/postinst" "$STAGE/DEBIAN/"
chmod 755 "$STAGE/DEBIAN/postinst"
find "$STAGE" -type d -exec chmod 755 {} +

mkdir -p "$PROJ/dist"
ROOTLESS="$PROJ/dist/隔空投送直达Sileo-1.0.0-rootless.deb"
dpkg-deb -Zgzip --root-owner-group -b "$STAGE" "$ROOTLESS"

# --- roothide repack (strips /var/jb, arch iphoneos-arm64e)
ROOTIDE="$PROJ/dist/隔空投送直达Sileo-1.0.0-roothide.deb"
PATH="$THEOS/toolchain/linux/iphone/bin:$PATH" \
    "$PROJ/roothide-repack.sh" "$ROOTLESS" "$ROOTIDE"

ls -l "$ROOTLESS" "$ROOTIDE"
sha256sum "$ROOTLESS" "$ROOTIDE"
