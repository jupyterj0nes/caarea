#!/bin/sh
# Runs the built caarea against the live root device and against /home as a folder, and
# looks for what plant-linux.sh left.
cd "$HOME"
DEV=$(findmnt -n -o SOURCE /)
[ "$DEV" = /dev/root ] && DEV=$(lsblk -lnpo NAME,MOUNTPOINT | awk '$2=="/"{print $1}')
rm -rf lstage live.csv
sudo ./caarea-src/target/release/caarea -f "$DEV" -o live.csv --stage-dir lstage --overwrite > live.log 2>&1
echo "exit $? device $DEV"
grep -E 'Threads|volume|mount|ext4|time zone|Extracted a total|⚠|not read|bzip2' live.log | cut -c1-260 | head -20
echo "== staged: $(sudo find lstage -type f | wc -l) files"
sudo find lstage -type f \( -name '.*history*' -o -name '.lesshst' \) | head
sudo find lstage -type f -path '*systemd*' | sed 's|/[^/]*$||' | sort | uniq -c | head
for m in rfmarker-python rfmarker-mysql rfmarker-less; do echo "== $m"; grep -a "$m" live.csv | cut -c1-330 | head -3; done
echo "== artifacts"; python3 - <<'PY'
import csv,collections
c=collections.Counter(); h=collections.Counter()
for r in csv.DictReader(open('live.csv',newline='',errors='replace')):
    c[r['artifact']]+=1; h[r['computer']]+=1
print(dict(h)); print(sorted(c.items(), key=lambda x:-x[1])[:40])
PY
echo "== folder run"
./caarea-src/target/release/caarea -d "$HOME" -o folder.csv --overwrite 2>&1 | grep -E 'Extracted a total|⚠' | cut -c1-200
grep -a -c 'linux:repl\|linux:pager' folder.csv
