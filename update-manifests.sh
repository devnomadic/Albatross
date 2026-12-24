#!/bin/sh

# Downloads the current cloud provider IP ranges. Each file is downloaded to a temporary folder and only
# replaces the existing one after its contents are checked, so a failed download never damages good data.

MANIFEST_DIR=./wwwroot/ip-manifests
AZURE_PAGE="https://www.microsoft.com/en-us/download/confirmation.aspx?id=56519"
AZURE_FILES="https://download.microsoft.com/download/7/1/D/71D86715-5596-4529-9B13-DA13A5DE5B63"

# What a complete manifest looks like: every range list the site and worker search is present and well formed
AWS_CHECK='(.prefixes | length > 0 and all(.[]; .ip_prefix | type == "string"))
    and (.ipv6_prefixes | length > 0 and all(.[]; .ipv6_prefix | type == "string"))'
GCP_CHECK='.prefixes | length > 0 and all(.[]; (.ipv4Prefix // .ipv6Prefix) | type == "string")'
ORACLE_CHECK='.regions | length > 0 and all(.[]; (.cidrs | type == "array")
    and all(.cidrs[], (.ipv6_cidrs // [])[]; .cidr | type == "string"))'
AZURE_CHECK='.values | length > 0 and all(.[]; .properties.addressPrefixes | type == "array" and all(.[]; type == "string"))'

if ! command -v jq >/dev/null 2>&1; then
    echo "⚠️  jq is needed to check the downloads. Keeping the existing manifests"
    exit 0
fi

TMP_DIR=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP_DIR"' EXIT

# Usage: download <url> <output file>. Fails on HTTP errors instead of saving the error page, and gives up
# on a server that stalls so it can't hold up a deployment.
download() {
    curl --proto '=https' --connect-timeout 15 --max-time 60 -fsSL "$1" -o "$2"
}

# Usage: update_manifest <name> <file name> <url> <version field> <jq check for a complete manifest>
update_manifest() {
    download "$3" "$TMP_DIR/$2" || {
        code=$?
        echo "❌ Failed to download $1 manifest"
        return "$code"
    }

    # Parse the whole file, so an error page or a cut-off download is rejected
    if ! version=$(jq -er ".$4" "$TMP_DIR/$2" 2>/dev/null) || ! jq -e "$5" "$TMP_DIR/$2" >/dev/null 2>&1; then
        echo "❌ Downloaded $1 file is not a valid manifest"
        return 1
    fi

    mv "$TMP_DIR/$2" "$MANIFEST_DIR/$2" || return 1
    echo "✅ $1 manifest updated successfully"
    echo "   Size: $(wc -c < "$MANIFEST_DIR/$2") bytes"
    echo "   $4: $version"
}

# Microsoft puts the date in the file name, so the current link has to be read from the download page
update_azure_from_page() {
    download "$AZURE_PAGE" "$TMP_DIR/azure_page.html" || return 1
    url=$(grep -o 'https://download.microsoft.com/download/[^"]*ServiceTags[^"]*\.json' "$TMP_DIR/azure_page.html" | head -n 1)
    if [ -z "$url" ]; then
        echo "❌ Could not discover current Azure Service Tags URL"
        return 1
    fi
    update_manifest "Azure" azure.json "$url" changeNumber "$AZURE_CHECK"
}

update_azure_from_recent_dates() {
    echo "🔄 Trying fallback method with recent dates..."
    for days in 0 1 2 3 4 5 6 7 14 21; do
        if [ "$(uname)" = "Darwin" ]; then
            date=$(date -j -v-"${days}"d +%Y%m%d)
        else
            date=$(date -d "${days} days ago" +%Y%m%d)
        fi
        # Most of these dates don't exist, so failures are expected here
        if update_manifest "Azure" azure.json "$AZURE_FILES/ServiceTags_Public_${date}.json" changeNumber "$AZURE_CHECK" 2>/dev/null >"$TMP_DIR/azure.log"; then
            cat "$TMP_DIR/azure.log"
            return 0
        elif [ $? -eq 28 ]; then
            echo "❌ The Azure download timed out"
            return 1
        fi
    done
    return 1
}

echo "🌐 Updating cloud IP manifests..."
mkdir -p "$MANIFEST_DIR"

echo "📦 Creating backup of existing manifests..."
mkdir -p ./manifest-backup
cp "$MANIFEST_DIR"/*.json ./manifest-backup/ 2>/dev/null || true

# One provider failing must not stop the others or the build: its existing file stays in use
echo "📡 Downloading AWS IP ranges..."
update_manifest "AWS" aws.json "https://ip-ranges.amazonaws.com/ip-ranges.json" syncToken "$AWS_CHECK" \
    || echo "⚠️  Keeping existing AWS manifest"

echo "📡 Downloading GCP IP ranges..."
update_manifest "GCP" gcp.json "https://www.gstatic.com/ipranges/cloud.json" creationTime "$GCP_CHECK" \
    || echo "⚠️  Keeping existing GCP manifest"

echo "📡 Downloading Oracle IP ranges..."
update_manifest "Oracle" oracle.json "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json" last_updated_timestamp "$ORACLE_CHECK" \
    || echo "⚠️  Keeping existing Oracle manifest"

echo "📡 Downloading Azure IP ranges..."
update_azure_from_page || update_azure_from_recent_dates \
    || echo "⚠️  Keeping existing Azure manifest"

echo "🎉 Manifest update completed!"
