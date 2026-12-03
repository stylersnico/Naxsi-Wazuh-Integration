#!/bin/sh
# Installs the naxsi decoder on a Wazuh manager:
#  1. copies the built-in ruleset/decoders/0170-nginx_decoders.xml to etc/decoders/,
#  2. replaces its nginx-naxsi decoder with decoders/nginx-naxsi.xml,
#  3. excludes the built-in file in ossec.conf (<decoder_exclude>),
#  4. checks the configuration. Nothing is restarted.
# Re-run it after every Wazuh upgrade, so the copy follows the new built-in file.
# Usage: sh install-decoder.sh [--dry-run]   (--dry-run writes to /tmp only)
set -eu
OSSEC=/var/ossec
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$OSSEC/ruleset/decoders/0170-nginx_decoders.xml
DST=$OSSEC/etc/decoders/0170-nginx_decoders.xml
CONF=$OSSEC/etc/ossec.conf
EXCL='<decoder_exclude>ruleset/decoders/0170-nginx_decoders.xml</decoder_exclude>'
if [ "${1:-}" = "--dry-run" ]; then DST=/tmp/0170-nginx_decoders.xml; fi

python3 - "$SRC" "$HERE/decoders/nginx-naxsi.xml" "$DST" <<'PY'
import re, sys
src, repl, dst = sys.argv[1:]
text = open(src, encoding="utf-8").read()
new = open(repl, encoding="utf-8").read().replace("\r\n", "\n")
pattern = re.compile(r'<decoder name="nginx-naxsi">.*?</decoder>\n?', re.S)
if len(pattern.findall(text)) != 1:
    sys.exit("expected exactly one nginx-naxsi decoder in " + src)
text = pattern.sub(lambda m: new.strip() + "\n", text)
open(dst, "w", encoding="utf-8").write(text)
PY
echo "written: $DST"
[ "$DST" = /tmp/0170-nginx_decoders.xml ] && exit 0

chown wazuh:wazuh "$DST"; chmod 660 "$DST"
if ! grep -qF "$EXCL" "$CONF"; then
  cp -p "$CONF" "$CONF.bak-naxsi"
  # first <ruleset> only; ownership and mode are kept by sed -i on the same file
  sed -i "0,/<ruleset>/s||<ruleset>\n    $EXCL|" "$CONF"
  echo "added to $CONF (backup: $CONF.bak-naxsi)"
fi
$OSSEC/bin/wazuh-analysisd -t && echo "config OK: restart the manager when ready"
