#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC_DIR="$SCRIPT_DIR/src"

V4_URL="https://iptoasn.com/data/ip2asn-v4.tsv.gz"
V6_URL="https://iptoasn.com/data/ip2asn-v6.tsv.gz"

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

# iptoasn.com sits behind Cloudflare and intermittently returns a 16-byte
# "error code: 1200" body with a 200 status when the origin is slow.
# Retry the download until we get a valid gzip stream (10 attempts,
# exponential backoff up to 30s).
download_asn() {
    local url="$1"
    local out="$2"
    local attempt
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if curl -sSL --fail --connect-timeout 15 --max-time 90 \
            "$url" -o "$out.gz" \
            && file "$out.gz" | grep -q "gzip compressed data"; then
            gunzip -f "$out.gz"
            return 0
        fi
        echo "  attempt $attempt failed (Cloudflare 1200 or transient); sleeping $((attempt * 3))s"
        sleep $((attempt * 3))
    done
    echo "ERROR: failed to download $url after 10 attempts" >&2
    return 1
}

echo "Downloading IPv4 ASN database..."
download_asn "$V4_URL" "$TMP_DIR/ip2asn-v4.tsv"
V4_LINES=$(wc -l < "$TMP_DIR/ip2asn-v4.tsv" | tr -d ' ')
echo "  $V4_LINES entries"

echo "Downloading IPv6 ASN database..."
download_asn "$V6_URL" "$TMP_DIR/ip2asn-v6.tsv"
V6_LINES=$(wc -l < "$TMP_DIR/ip2asn-v6.tsv" | tr -d ' ')
echo "  $V6_LINES entries"

# The published lists match a network by its AS number, but the owner's text is
# still read where a list holds words (shared-infrastructure-db.json) and in
# whitelist entries without a number, through the name of the network: what is
# before the dash of "HANDLE - Organization" (`network_name`, src/asn_db.rs).
# iptoasn.com has changed that text before (2026-11-02). When a network the
# tests anchor on (src/asn.rs) is not named as they expect, keep the current
# databases: adopting a table that names networks otherwise is a change of the
# readers and of the lists, not a refresh.
anchor_matches() {
    awk -F'\t' -v as="$2" -v name="$3" \
        '$3 == as { split($5, part, " - "); found = (part[1] == name); exit } END { exit !found }' "$1"
}
for anchor in 174:COGENT-174 714:APPLE-ENGINEERING 8075:MICROSOFT-CORP-MSN-AS-BLOCK 13335:CLOUDFLARENET \
    15169:GOOGLE 16509:AMAZON-02 36459:GITHUB 54113:FASTLY; do
    if ! anchor_matches "$TMP_DIR/ip2asn-v4.tsv" "${anchor%%:*}" "${anchor#*:}"; then
        echo "WARNING: the downloaded ASN data no longer names AS${anchor%%:*} \"${anchor#*:}\"." >&2
        echo "  Keeping the current src/asn_v4_db.rs and src/asn_v6_db.rs." >&2
        exit 0
    fi
done

# The owner and the country are written once for each network, and the ranges
# nobody announces are left out: half the size in every program that embeds it.
python3 -I "$SCRIPT_DIR/tools/compact_asn.py" "$TMP_DIR/ip2asn-v4.tsv" "$TMP_DIR/v4.tsv"
python3 -I "$SCRIPT_DIR/tools/compact_asn.py" "$TMP_DIR/ip2asn-v6.tsv" "$TMP_DIR/v6.tsv"

echo "Writing src/asn_v4_db.rs..."
{
  printf 'pub static ASN_V4_DB: &str = r###"\n'
  cat "$TMP_DIR/v4.tsv"
  printf '"###;\n'
} > "$SRC_DIR/asn_v4_db.rs"

echo "Writing src/asn_v6_db.rs..."
{
  printf 'pub static ASN_V6_DB: &str = r###"\n'
  cat "$TMP_DIR/v6.tsv"
  printf '"###;\n'
} > "$SRC_DIR/asn_v6_db.rs"

echo "Done. Updated ASN databases:"
echo "  asn_v4_db.rs: $V4_LINES IPv4 ranges"
echo "  asn_v6_db.rs: $V6_LINES IPv6 ranges"
