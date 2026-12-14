#!/bin/bash
# Checks on a Linux lab host of what December's second round added, each a part named by
# the first argument:
#   span   a volume group on the disks of two images, the volume going from one to the other
#   raid   a RAID 1 volume on two images, read from one leg
#   types  a thin volume and a striped one: named, not read
#   4kn    a GPT disk with 4096-byte sectors
#   zip    reports written in a compressed NTFS folder and deleted
#   bz2    a bzip2 log, read
#   undo   what the parts left
# Lab only.
W="$HOME/v5"; C="$HOME/caarea-src/target/release/caarea"
mkdir -p "$W"; cd "$W"; sudo mkdir -p /mnt/rf5
count() { printf '  %s : %s\n' "$2" "$(grep -c -- "$2" "$1" 2>/dev/null)"; grep -m1 -- "$2" "$1" 2>/dev/null | cut -c1-230 | sed 's/^/     e.g. /'; }
loops() { for f in "$@"; do for l in $(sudo losetup -j "$W/$f" | cut -d: -f1); do sudo losetup -d "$l"; done; done; }
fill() { # $1 host name, $2 megabytes of filler written first
  sudo dd if=/dev/urandom of=/mnt/rf5/filler bs=1M count="$2" status=none
  sudo mkdir -p /mnt/rf5/etc /mnt/rf5/var/log /mnt/rf5/home/ana
  echo "$1" | sudo tee /mnt/rf5/etc/hostname >/dev/null; echo UTC | sudo tee /mnt/rf5/etc/timezone >/dev/null
  printf 'root:x:0:0:root:/root:/bin/bash\nana:x:1001:1001::/home/ana:/bin/bash\n' | sudo tee /mnt/rf5/etc/passwd >/dev/null
  printf 'Dec 14 07:00:01 %s sudo:      ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/echo %s-sudo\n' "$1" "$1" | sudo tee /mnt/rf5/var/log/auth.log >/dev/null
  printf '#1765700100\necho %s-history\n' "$1" | sudo tee /mnt/rf5/home/ana/.bash_history >/dev/null
  sudo sync
}
run() { # $1 name, rest: arguments
  n="$1"; shift
  sudo "$C" "$@" -o "$W/$n.csv" --overwrite > "$W/$n.log" 2>&1; echo "== $n: exit $?, rows $(($(wc -l < "$W/$n.csv" 2>/dev/null || echo 1)-1))"
  grep -E 'LVM|olume group|ogical volume|physical volume|mirror|raid|thin|striped|partition|4096|⚠|rror' "$W/$n.log" | grep -v 'Analyzing' | cut -c1-330 | head -12 | sed 's/^/  | /'
}

case "$1" in
span)
  sudo umount /mnt/rf5 2>/dev/null; sudo vgchange -an vgspan >/dev/null 2>&1; loops spanA.img spanB.img
  rm -f spanA.img spanB.img; truncate -s 200M spanA.img spanB.img
  A=$(sudo losetup -f --show spanA.img); B=$(sudo losetup -f --show spanB.img)
  sudo pvcreate -q -ff -y $A $B >/dev/null && sudo vgcreate -q vgspan $A $B >/dev/null
  sudo lvcreate -q -y -n root -L 150M vgspan $A >/dev/null && sudo lvextend -q -L +150M vgspan/root $B >/dev/null
  sudo mkfs.ext4 -q -F /dev/vgspan/root && sudo mount /dev/vgspan/root /mnt/rf5
  fill rfspan 160
  sudo lvs -a -o lv_name,segtype,seg_size,devices vgspan | sed 's/^/  /'
  sudo umount /mnt/rf5; sudo vgchange -an vgspan >/dev/null; sudo losetup -d $A $B
  run span-both -f "$W/spanA.img" -f "$W/spanB.img"; count span-both.csv rfspan-sudo; count span-both.csv rfspan-history
  run span-rev -f "$W/spanB.img" -f "$W/spanA.img"; count span-rev.csv rfspan-sudo; count span-rev.csv rfspan-history
  mkdir -p spandir; ln -f spanA.img spandir/; ln -f spanB.img spandir/
  run span-dir -d "$W/spandir"; count span-dir.csv rfspan-sudo
  run span-one -f "$W/spanA.img"; count span-one.csv rfspan-sudo
  ;;
raid)
  sudo umount /mnt/rf5 2>/dev/null; sudo vgchange -an vgraid >/dev/null 2>&1; loops raidA.img raidB.img
  rm -f raidA.img raidB.img; truncate -s 200M raidA.img raidB.img
  A=$(sudo losetup -f --show raidA.img); B=$(sudo losetup -f --show raidB.img)
  sudo pvcreate -q -ff -y $A $B >/dev/null && sudo vgcreate -q vgraid $A $B >/dev/null
  sudo lvcreate -q -y --type raid1 -m1 -n root -L 120M vgraid >/dev/null
  for i in $(seq 1 60); do s=$(sudo lvs --noheadings -o sync_percent vgraid/root | tr -d ' '); [ "$s" = "100.00" ] && break; sleep 1; done
  sudo mkfs.ext4 -q -F /dev/vgraid/root && sudo mount /dev/vgraid/root /mnt/rf5
  fill rfraid 20
  sudo lvs -a -o lv_name,segtype,sync_percent,devices vgraid | sed 's/^/  /'
  sudo umount /mnt/rf5; sudo vgchange -an vgraid >/dev/null; sudo losetup -d $A $B
  run raid-a -f "$W/raidA.img"; count raid-a.csv rfraid-sudo
  run raid-b -f "$W/raidB.img"; count raid-b.csv rfraid-sudo
  run raid-both -f "$W/raidA.img" -f "$W/raidB.img"; count raid-both.csv rfraid-sudo; count raid-both.csv rfraid-history
  ;;
types)
  sudo vgchange -an vgtyp >/dev/null 2>&1; loops typA.img typB.img
  rm -f typA.img typB.img; truncate -s 300M typA.img typB.img
  A=$(sudo losetup -f --show typA.img); B=$(sudo losetup -f --show typB.img)
  sudo pvcreate -q -ff -y $A $B >/dev/null && sudo vgcreate -q vgtyp $A $B >/dev/null
  sudo lvcreate -q -y --type thin-pool -L 100M -n pool0 vgtyp >/dev/null 2>&1 && sudo lvcreate -q -y -V 80M --thin -n thin1 vgtyp/pool0 >/dev/null 2>&1
  sudo lvcreate -q -y -i2 -I64 -n fast -L 80M vgtyp $A $B >/dev/null
  sudo mkfs.ext4 -q -F /dev/vgtyp/thin1 2>/dev/null; sudo mkfs.ext4 -q -F /dev/vgtyp/fast
  sudo lvs -a -o lv_name,segtype,devices vgtyp | sed 's/^/  /'
  sudo vgchange -an vgtyp >/dev/null; sudo losetup -d $A $B
  run types -f "$W/typA.img" -f "$W/typB.img"
  ;;
4kn)
  sudo umount /mnt/rf5 2>/dev/null; loops disk4kn.img
  rm -f disk4kn.img; truncate -s 300M disk4kn.img
  L=$(sudo losetup -f --show --sector-size 4096 -P disk4kn.img)
  sudo sgdisk -n1:0:+100M -t1:8300 -n2:0:0 -t2:0700 $L >/dev/null && sudo partprobe $L
  sudo mkfs.ext4 -q -F ${L}p1 && sudo mkfs.ntfs -q -Q -s 4096 ${L}p2 >/dev/null 2>&1
  sudo mount ${L}p1 /mnt/rf5; fill rf4kn 5; sudo umount /mnt/rf5
  sudo sgdisk -p $L | grep -E 'Sector size|^ +[0-9]' | sed 's/^/  /'
  sudo losetup -d $L
  run 4kn -f "$W/disk4kn.img"; count 4kn.csv rf4kn-sudo; count 4kn.csv rf4kn-history
  grep -E 'NTFS partition|ext.* partition' 4kn.log | cut -c1-200 | head -4 | sed 's/^/  | /'
  ;;
zip)
  command -v setfattr >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq attr >/dev/null 2>&1
  sudo umount /mnt/rf5 2>/dev/null
  rm -f zip-ntfs.img; truncate -s 200M zip-ntfs.img; mkfs.ntfs -q -F -Q zip-ntfs.img >/dev/null 2>&1
  sudo mount -t ntfs-3g -o loop,compression zip-ntfs.img /mnt/rf5
  sudo mkdir -p /mnt/rf5/WER; sudo setfattr -h -v 0x00000810 -n system.ntfs_attrib_be /mnt/rf5/WER
  sudo python3 - <<'EOF'
import datetime
t0 = datetime.datetime(2026, 12, 14, 5, 0, 0)
ft = int((t0 - datetime.datetime(1601, 1, 1)).total_seconds()) * 10**7
for n in range(4):
    app = 'rfzipwer%d.exe' % n
    lines = ['Version=1', 'EventType=APPCRASH', 'EventTime=%d' % (ft + n * 10**7), 'ReportType=2', 'Consent=1', 'Sig[0].Name=Application Name', 'Sig[0].Value=' + app, 'Sig[1].Name=Application Version', 'Sig[1].Value=1.0.0.0', 'Sig[2].Name=Fault Module Name', 'Sig[2].Value=rfmod.dll', 'Sig[3].Name=Exception Code', 'Sig[3].Value=c0000005']
    lines += ['LoadedModule[%d]=C:\\Windows\\System32\\mod%03d-%d.dll' % (i, i * 7919 % 997, n) for i in range(60 + 200 * n)]
    lines += ['FriendlyEventName=Stopped working', 'ConsentKey=APPCRASH', 'AppName=' + app, 'AppPath=C:\\Users\\Public\\' + app, 'NsPartner=windows', 'NsGroup=windows8', 'ApplicationIdentity=00000000000000000000000000000000']
    open('/mnt/rf5/WER/Report%d.wer' % n, 'wb').write(b'\xff\xfe' + ('\r\n'.join(lines) + '\r\n').encode('utf-16-le'))
EOF
  sudo sync
  for f in /mnt/rf5/WER/Report*.wer; do echo "  $(basename $f) $(stat -c %s $f) bytes, on disk $(du -k $f | cut -f1) KB, attrib $(sudo getfattr -h -e hex -n system.ntfs_attrib_be $f 2>/dev/null | grep = | cut -d= -f2)"; done
  sudo umount /mnt/rf5
  cp zip-ntfs.img zip-kept.img
  sudo mount -t ntfs-3g -o loop,compression zip-ntfs.img /mnt/rf5; sudo rm -rf /mnt/rf5/WER; sudo sync; sudo umount /mnt/rf5
  for n in zip-kept zip-ntfs; do
    sudo "$C" -f "$W/$n.img" --carve -o "$W/$n.csv" --overwrite > "$W/$n.log" 2>&1; echo "== $n: exit $?, rows $(($(wc -l < $n.csv)-1))"
    grep -E 'error report|compressed' $n.log | cut -c1-300 | head -4 | sed 's/^/  | /'
    count $n.csv rfzipwer; grep rfzipwer $n.csv | cut -d, -f3,5 | sort | uniq -c | sed 's/^/    /'
  done
  ;;
bz2)
  rm -rf bz; mkdir -p bz/etc bz/var/log; echo rfbz > bz/etc/hostname
  printf 'Dec 14 07:00:01 rfbz sudo:      ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/echo rfbz-plain\n' > bz/var/log/auth.log
  printf 'Dec 13 07:00:01 rfbz sudo:      ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/echo rfbz-packed\n' > bz/var/log/auth.log.1; bzip2 bz/var/log/auth.log.1
  "$C" -d "$W/bz" -o "$W/bz.csv" --overwrite > "$W/bz.log" 2>&1; echo "== bz2: exit $?, rows $(($(wc -l < bz.csv)-1))"
  grep -i -E 'bz2|bzip|not opened' bz.log | cut -c1-200 | sed 's/^/  | /'
  count bz.csv rfbz-plain; count bz.csv rfbz-packed
  ;;
undo)
  sudo umount /mnt/rf5 2>/dev/null
  for g in vgspan vgraid vgtyp; do sudo vgchange -an $g >/dev/null 2>&1; done
  loops spanA.img spanB.img raidA.img raidB.img typA.img typB.img disk4kn.img
  sudo rm -rf "$W" /mnt/rf5; echo undone
  ;;
esac
