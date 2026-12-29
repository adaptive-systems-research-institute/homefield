#!/bin/sh
# Download the public catalogs that `homefield threat-graph build` reads.
#
# Usage: scripts/fetch-threat-data.sh <directory>
# Homefield itself never downloads them. The build records the digest of each.
set -eu

dest=${1:?usage: scripts/fetch-threat-data.sh <directory>}
mkdir -p "$dest"
raw=https://raw.githubusercontent.com

fetch() {
  curl -fsSL --retry 3 -o "$dest/$1.part" "$raw/$2"
  mv "$dest/$1.part" "$dest/$1"
}

fetch kev.json cisagov/kev-data/develop/known_exploited_vulnerabilities.json
fetch capec.json mitre/cti/master/capec/2.1/stix-capec.json
fetch attack.json mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
echo "threat catalogs are in $dest"
