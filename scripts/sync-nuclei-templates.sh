#!/bin/sh
# 离线/代理环境下加载 nuclei 模板到持久卷。
# 用法（宿主机）：
#   curl.exe -L -x http://127.0.0.1:7897 -o nt.zip https://ghproxy.net/https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip
#   docker cp nt.zip autohunter:/tmp/nt.zip
#   docker exec autohunter sh /app/scripts/sync-nuclei-templates.sh /tmp/nt.zip
set -eu
ZIP="${1:-/tmp/nt.zip}"
DST=/app/data/nuclei-templates
TMP=$(mktemp -d)
python3 -c "import zipfile,sys;zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$ZIP" "$TMP"
src=$(ls -d "$TMP"/*/ | head -1)
mkdir -p "$DST"
rm -rf "$DST"/*.yaml "$DST"/*/ 2>/dev/null || true
cp -a "$src". "$DST"/
rm -rf "$TMP" "$ZIP"
rm -rf /root/nuclei-templates && ln -sfn "$DST" /root/nuclei-templates
echo "nuclei templates: $(find -L "$DST" -name '*.yaml' | wc -l) files -> /root/nuclei-templates"
