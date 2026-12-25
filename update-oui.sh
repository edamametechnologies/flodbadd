#!/usr/bin/env bash
# Refresh src/oui_db.rs, the MAC address vendor table, from the IEEE
# Registration Authority's public listings (tools/build_oui_db.py: sources,
# terms of use, spelling of names).
#
# Not part of the pre-release data refresh: vendor names are matched by their
# exact spelling, so read the change it prints before committing it.
#
#   ./update-oui.sh [--accept-large-change]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE_URL="https://standards-oui.ieee.org"

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

# The registry answers some requests with an empty body or an error page: a
# listing starts with its column names.
download_listing() {
    local path="$1"
    local out
    out="$TMP_DIR/$(basename "$path")"
    local attempt
    for attempt in 1 2 3 4 5 6; do
        if curl -sSL --fail --proto '=https' --connect-timeout 15 --max-time 180 \
            "$BASE_URL/$path" -o "$out" \
            && head -c 64 "$out" | grep -q '^Registry,Assignment,'; then
            return 0
        fi
        echo "  attempt $attempt for $path failed; sleeping $((attempt * 5))s"
        sleep $((attempt * 5))
    done
    echo "ERROR: failed to download $BASE_URL/$path" >&2
    return 1
}

echo "Downloading the IEEE listings..."
for listing in oui/oui.csv oui28/mam.csv oui36/oui36.csv iab/iab.csv cid/cid.csv; do
    download_listing "$listing"
done

echo "Writing src/oui_db.rs..."
python3 -I "$SCRIPT_DIR/tools/build_oui_db.py" "$TMP_DIR" "$SCRIPT_DIR/src/oui_db.rs" \
    --date "$(date -u +%Y-%m-%d)" "$@"
