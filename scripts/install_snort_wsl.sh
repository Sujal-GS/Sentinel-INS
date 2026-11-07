#!/bin/bash
set -e
export DEBIAN_FRONTEND=noninteractive

mkdir -p /tmp/snort_debs
cd /tmp/snort_debs

BASE_SNORT="http://archive.ubuntu.com/ubuntu/pool/universe/s/snort"
FILES=(
    "snort-common_2.9.20-0+deb11u1ubuntu1_all.deb"
    "snort-rules-default_2.9.20-0+deb11u1ubuntu1_all.deb"
    "snort-common-libraries_2.9.20-0+deb11u1ubuntu1_amd64.deb"
    "snort_2.9.20-0+deb11u1ubuntu1_amd64.deb"
)

for f in "${FILES[@]}"; do
    if [ ! -f "$f" ]; then
        echo "Downloading $f..."
        curl -s -O "$BASE_SNORT/$f"
    fi
done

PCRE_DEB="libpcre3_8.39-13ubuntu0.22.04.1_amd64.deb"
if [ ! -f "$PCRE_DEB" ]; then
    echo "Downloading $PCRE_DEB..."
    curl -s -O "http://archive.ubuntu.com/ubuntu/pool/main/p/pcre3/$PCRE_DEB"
fi

echo "Installing prerequisites from apt..."
apt-get update -qq
apt-get install -y -qq libdumbnet1 libdaq2t64 libnetfilter-queue1 libnghttp2-14 libpcap0.8t64 rsyslog logrotate net-tools

echo "Installing libpcre3..."
dpkg -i "$PCRE_DEB"

echo "Installing snort packages..."
dpkg -i snort-common_2.9.20-0+deb11u1ubuntu1_all.deb
dpkg -i snort-rules-default_2.9.20-0+deb11u1ubuntu1_all.deb
dpkg -i snort-common-libraries_2.9.20-0+deb11u1ubuntu1_amd64.deb
dpkg -i snort_2.9.20-0+deb11u1ubuntu1_amd64.deb || true

echo "Configuring packages..."
apt-get install -f -y -qq || true

which snort
snort -V
