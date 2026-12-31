# shellcheck shell=bash

# HMAC-SHA256 of stdin with WEBHOOK_SECRET. openssl takes an HMAC key only as an
# argument, and each local user can read arguments. So this builds the HMAC
# (RFC 2104) from plain digests and gives the key to openssl on stdin.
# The caller must set pipefail: a failed tool then gives no signature.
webhook_signature() {
    local key sig ipad='' opad='' byte i
    key=$(printf '%s' "$WEBHOOK_SECRET" | od -An -v -tx1 | tr -d ' \n') || return 1
    if [ "${#key}" -gt 128 ]; then
        key=$(printf '%s' "$WEBHOOK_SECRET" | openssl dgst -sha256 -binary | od -An -v -tx1 | tr -d ' \n') || return 1
    fi
    for ((i = 0; i < 128; i += 2)); do
        byte=$((16#0${key:i:2}))
        printf -v ipad '%s\\x%02x' "$ipad" $((byte ^ 0x36))
        printf -v opad '%s\\x%02x' "$opad" $((byte ^ 0x5c))
    done
    sig=$({
        printf '%b' "$opad"
        { printf '%b' "$ipad"; cat; } | openssl dgst -sha256 -binary
    } | openssl dgst -sha256 | awk '{print $2}') || return 1
    printf '%s\n' "$sig"
}
