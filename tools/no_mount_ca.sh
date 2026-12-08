#!/system/bin/sh
# Install / remove a CA in Android's real /system cert store - no mounts.
#
# The app's own Android certificate injection (see
# local-patches/server/adb-commands.ts, injectSystemCertificate) shadows
# /system/etc/security/cacerts with a tmpfs. That trusts the CA, but it leaves a
# mount point behind, and anything that looks at /proc/mounts (or the Magisk
# module that does the same thing) can see it.
#
# This script instead writes the certificate into the ext4 partition under
# /system and puts the partition straight back to read-only, so `mount | grep
# cacerts` is empty and the cert survives reboots like a factory-installed one.
# Only do this on a device you own: if the partition is mid-write when the device
# dies, /system can be left inconsistent.
#
# Usage, on the device, as root:
#   sh /data/local/tmp/no_mount_ca.sh install /data/local/tmp/ca.pem d282ee74
#   sh /data/local/tmp/no_mount_ca.sh remove  d282ee74
#   sh /data/local/tmp/no_mount_ca.sh status  d282ee74
# (`d282ee74` is the certificate's Android hash: openssl x509 -in ca.pem -noout
#  -subject_hash_old)
#
# tools/android_system_ca.py does the pre-checks, push and verification around
# this script; running it by hand is for when you already know the device is fine.
#
# Read-only, no mount, no reboot: this script never reboots. A reboot is what
# makes every process pick the change up - the caller decides when.
set -u

CACERTS="${HTK_CACERTS_DIR:-/system/etc/security/cacerts}"
MOUNT_POINT="${HTK_MOUNT_POINT:-/}"
LABEL="${HTK_SELINUX_LABEL:-u:object_r:system_security_cacerts_file:s0}"

MOUNT="${HTK_MOUNT_BIN:-mount}"
CHOWN="${HTK_CHOWN_BIN:-chown}"
CHMOD="${HTK_CHMOD_BIN:-chmod}"
CHCON="${HTK_CHCON_BIN:-chcon}"
CP="${HTK_CP_BIN:-cp}"
RM="${HTK_RM_BIN:-rm}"
LS="${HTK_LS_BIN:-ls}"
SYNC="${HTK_SYNC_BIN:-sync}"
SHA256="${HTK_SHA256_BIN:-sha256sum}"

# 1 while the partition is known to be read-only, so the exit trap only has to
# remount when something went wrong half way through a write.
RO_DONE=1

# Set while a freshly written cert has not been verified yet, so a failure in the
# middle of the write removes it instead of leaving a half-configured store.
PARTIAL_TARGET=""

say() { printf 'HTK: %s\n' "$*"; }
warn() { printf 'HTK-WARNING: %s\n' "$*" >&2; }
err() { printf 'HTK-ERROR: %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

usage() {
    err "usage: $0 install <cert.pem> <subject_hash_old> | remove <subject_hash_old> | status <subject_hash_old>"
    exit 2
}

# The hash becomes a file name and part of a root command line: exactly 8 hex.
valid_hash() {
    case "$1" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f] | \
        [0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F]) return 0 ;;
        *) return 1 ;;
    esac
}

digest_of() {
    $SHA256 "$1" 2>/dev/null | cut -d' ' -f1
}

mount_opts() {
    # Last field group of the mount entry for our mount point, or empty.
    while read -r dev mnt fstype opts rest; do
        if [ "$mnt" = "$MOUNT_POINT" ]; then
            printf '%s\n' "$opts"
            return 0
        fi
    done < /proc/mounts
    return 0
}

# Leave the partition read-only on every exit path, including a failed write.
cleanup() {
    if [ -n "$PARTIAL_TARGET" ]; then
        $RM -f "$PARTIAL_TARGET" 2>/dev/null && warn "removed the incomplete $PARTIAL_TARGET"
        PARTIAL_TARGET=""
    fi
    if [ "$RO_DONE" -eq 0 ]; then
        if $MOUNT -o remount,ro "$MOUNT_POINT" >/dev/null 2>&1; then
            RO_DONE=1
            say "remounted $MOUNT_POINT read-only"
        else
            err "could not remount $MOUNT_POINT read-only - DO IT NOW, by hand:"
            err "  mount -o remount,ro $MOUNT_POINT"
        fi
    fi
}

trap cleanup EXIT
trap 'err "interrupted"; exit 130' INT TERM HUP

do_install() {
    cert="$1"
    hash="$2"
    target="$CACERTS/$hash.0"

    [ -n "$cert" ] && [ -n "$hash" ] || usage
    valid_hash "$hash" || die "bad subject hash: $hash (expected 8 hex digits)"
    [ -d "$CACERTS" ] || die "no such directory: $CACERTS"
    [ -r "$cert" ] || die "cannot read certificate: $cert"

    cert_digest="$(digest_of "$cert")"
    [ -n "$cert_digest" ] || die "cannot hash $cert"

    if [ -f "$target" ]; then
        if [ "$(digest_of "$target")" = "$cert_digest" ]; then
            say "already installed with identical content: $target"
            if [ "$(mount_opts)" = "" ]; then
                warn "cannot read mount options for $MOUNT_POINT from /proc/mounts"
            fi
            say "HTK-RESULT unchanged path=$target sha256=$cert_digest"
            return 0
        fi
        die "$target exists with different content - remove it first: $0 remove $hash"
    fi

    say "remounting $MOUNT_POINT read-write"
    $MOUNT -o remount,rw "$MOUNT_POINT" >/dev/null 2>&1 || die "remount rw failed for $MOUNT_POINT"
    RO_DONE=0

    say "writing $target"
    PARTIAL_TARGET="$target"
    $CP "$cert" "$target" || die "copy to $target failed"

    $CHOWN root:root "$target" || die "chown failed on $target"
    $CHMOD 644 "$target" || die "chmod failed on $target"
    if command -v "$CHCON" >/dev/null 2>&1; then
        $CHCON "$LABEL" "$target" || die "chcon $LABEL failed on $target"
    else
        warn "$CHCON not found - SELinux label left as inherited"
    fi

    $SYNC

    written_digest="$(digest_of "$target")"
    [ "$written_digest" = "$cert_digest" ] || die "read-back of $target does not match the source certificate"
    PARTIAL_TARGET=""

    $LS -laZ "$target" 2>/dev/null || $LS -la "$target" 2>/dev/null || true
    say "certificates in $CACERTS: $($LS "$CACERTS" | wc -l | tr -d ' ')"

    $MOUNT -o remount,ro "$MOUNT_POINT" >/dev/null 2>&1 || warn "could not remount ro - run: mount -o remount,ro $MOUNT_POINT"
    RO_DONE=1

    say "HTK-RESULT installed path=$target sha256=$written_digest"
    say "reboot to make every process trust it"
}

do_remove() {
    hash="$1"
    target="$CACERTS/$hash.0"

    [ -n "$hash" ] || usage
    valid_hash "$hash" || die "bad subject hash: $hash (expected 8 hex digits)"
    [ -d "$CACERTS" ] || die "no such directory: $CACERTS"

    if [ ! -e "$target" ]; then
        say "not installed: $target"
        say "HTK-RESULT absent path=$target"
        return 0
    fi

    say "remounting $MOUNT_POINT read-write"
    $MOUNT -o remount,rw "$MOUNT_POINT" >/dev/null 2>&1 || die "remount rw failed for $MOUNT_POINT"
    RO_DONE=0

    say "removing $target"
    $RM -f "$target" || die "could not remove $target"
    $SYNC
    [ -e "$target" ] && die "$target is still present after rm"

    $MOUNT -o remount,ro "$MOUNT_POINT" >/dev/null 2>&1 || warn "could not remount ro - run: mount -o remount,ro $MOUNT_POINT"
    RO_DONE=1

    say "certificates in $CACERTS: $($LS "$CACERTS" | wc -l | tr -d ' ')"
    say "HTK-RESULT removed path=$target"
    say "reboot to make every process forget it"
}

do_status() {
    hash="$1"
    target="$CACERTS/$hash.0"

    [ -n "$hash" ] || usage
    valid_hash "$hash" || die "bad subject hash: $hash (expected 8 hex digits)"
    opts="$(mount_opts)"
    if [ -e "$target" ]; then
        say "present: $target sha256=$(digest_of "$target")"
        say "HTK-RESULT status path=$target present=yes sha256=$(digest_of "$target") mount_opts=${opts:-unknown}"
    else
        say "absent: $target"
        say "HTK-RESULT status path=$target present=no mount_opts=${opts:-unknown}"
    fi
}

case "${1:-}" in
    install) shift; [ $# -eq 2 ] || usage; do_install "$1" "$2" ;;
    remove)  shift; [ $# -eq 1 ] || usage; do_remove "$1" ;;
    status)  shift; [ $# -eq 1 ] || usage; do_status "$1" ;;
    *) usage ;;
esac
