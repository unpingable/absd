"""Explicit fresh operator-image profiles; existing disks keep their geometry."""

DEFAULT_PROFILE = "256m"
DEFAULT_IMAGE_BYTES = 256 * 1024 * 1024
LEGACY_IMAGE_BYTES = 128 * 1024 * 1024
MEDIUM_IMAGE_BYTES = 512 * 1024 * 1024
LARGE_IMAGE_BYTES = 2 * 1024 * 1024 * 1024
PROFILES = {"128m": LEGACY_IMAGE_BYTES, DEFAULT_PROFILE: DEFAULT_IMAGE_BYTES,
            "512m": MEDIUM_IMAGE_BYTES, "2g": LARGE_IMAGE_BYTES}
PROFILE_CHOICES = ", ".join(PROFILES)


def image_bytes(profile):
    try:
        return PROFILES[profile]
    except (KeyError, TypeError):
        raise ValueError(f"unknown operator disk profile {profile!r}; choose {PROFILE_CHOICES}") from None


def is_writable_size(size):
    """Policy only: callers must still validate the actual layout and state."""
    return size in PROFILES.values()


# The native C toolchain (/share/absd-clang, ABSD_NATIVE_C_TOOLCHAIN) needs the
# 2 GiB disk: with the audited #121 payload a 512 MiB disk imports but lacks
# successor headroom (2,769 blocks short on the retained developer selection,
# #121 audit defect D2), and 128 MiB cannot hold the payload. Refused before
# any disk is created, instead of after a full import.
NATIVE_C_PROFILE = "2g"
NATIVE_C_PREFIX = "/share/absd-clang/"


def profile_of_size(size):
    """The profile name of an existing disk of SIZE bytes, or None for other geometries."""
    return {value: name for name, value in PROFILES.items()}.get(size)


def require_native_c_profile(paths, profile):
    """Refuse a disk smaller than 2 GiB for a tree that carries the native C
    toolchain: fresh disks (build, install), the disk a release is staged on
    and the disk migration makes."""
    if profile != NATIVE_C_PROFILE and any(NATIVE_C_PREFIX in path for path in paths):
        raise ValueError(f"the native C toolchain ({NATIVE_C_PREFIX}) needs --disk-profile {NATIVE_C_PROFILE}, "
                         f"not {profile or DEFAULT_PROFILE}: smaller disks lack successor headroom")
