export THEOS_PACKAGE_DIR = build
ARCHS = arm64 arm64e
TARGET := iphone:clang:16.5:15.0
THEOS_PACKAGE_SCHEME ?= rootless
INSTALL_TARGET_PROCESSES = SpringBoard

include $(THEOS)/makefiles/common.mk

# Two renamed dylibs, one per host process: the original single
# AirDropDeb2Sileo.dylib (Mode=Any, springboard+sharingd) never
# produced a constructor log line on device while the Dopamine
# injection toggle was on, and its first build crashed SpringBoard
# (old clang) — a per-name ElleKit blacklist cannot be ruled out.
# Splitting also isolates the sharingd filter (Executables only,
# AirDropIPAFix precedent) from the SpringBoard one.
TWEAK_NAME = DebDirectSB DebDirectSharing
DebDirectSB_FILES = AirDropDeb2Sileo.m
DebDirectSB_CFLAGS = -fobjc-arc -O2 -Wno-deprecated-declarations
DebDirectSB_FRAMEWORKS = Foundation
DebDirectSB_LDFLAGS = -Wl,-fixup_chains -Wl,-undefined,dynamic_lookup
DebDirectSharing_FILES = AirDropDeb2Sileo.m
DebDirectSharing_CFLAGS = -fobjc-arc -O2 -Wno-deprecated-declarations
DebDirectSharing_FRAMEWORKS = Foundation
DebDirectSharing_LDFLAGS = -Wl,-fixup_chains -Wl,-undefined,dynamic_lookup

include $(THEOS_MAKE_PATH)/tweak.mk
