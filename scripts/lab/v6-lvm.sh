#!/bin/bash
# Two LVM checks on a Linux lab host:
#   mirror  a volume of the old `mirror` type on two images, read from one leg and from both
#   zipped  a volume group on two images, one of them given inside a zip
#   undo    what the parts left
# Lab only.
W="$HOME/v6"; C="$HOME/caarea-src/target/release/caarea"
mkdir -p "$W"; cd "$W"; sudo mkdir -p /mnt/rf6
count() { printf '  %s : %s\n' "$2" "$(grep -c -- "$2" "$1" 2>/dev/null)"; }
loops() { for f in "$@"; do for l in $(sudo losetup -j "$W/$f" | cut -d: -f1); do sudo losetup -d "$l"; done; done; }
fill() {
  sudo dd if=/dev/urandom of=/mnt/rf6/filler bs=1M count="$2" status=none
  sudo mkdir -p /mnt/rf6/etc /mnt/rf6/var/log /mnt/rf6/home/ana
  echo "$1" | sudo tee /mnt/rf6/etc/hostname >/dev/null; echo UTC | sudo tee /mnt/rf6/etc/timezone >/dev/null
  printf 'root:x:0:0:root:/root:/bin/bash\nana:x:1001:1001::/home/ana:/bin/bash\n' | sudo tee /mnt/rf6/etc/passwd >/dev/null
  printf 'Dec 14 07:00:01 %s sudo:      ana : TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/usr/bin/echo %s-sudo\n' "$1" "$1" | sudo tee /mnt/rf6/var/log/auth.log >/dev/null
  printf '#1765700100\necho %s-history\n' "$1" | sudo tee /mnt/rf6/home/ana/.bash_history >/dev/null
  sudo sync
}
run() {
  n="$1"; shift
  sudo "$C" "$@" -o "$W/$n.csv" --overwrite > "$W/$n.log" 2>&1; echo "== $n: exit $?, rows $(($(wc -l < "$W/$n.csv" 2>/dev/null || echo 1)-1))"
  grep -E 'LVM|olume group|ogical volume|physical volume|mirror|raid|⚠|rror' "$W/$n.log" | grep -v 'Analyzing' | cut -c1-330 | head -10 | sed 's/^/  | /'
}
case "$1" in
mirror)
  sudo umount /mnt/rf6 2>/dev/null; sudo vgchange -an vgmir >/dev/null 2>&1; loops mirA.img mirB.img
  rm -f mirA.img mirB.img; truncate -s 200M mirA.img mirB.img
  A=$(sudo losetup -f --show mirA.img); B=$(sudo losetup -f --show mirB.img)
  sudo pvcreate -q -ff -y $A $B >/dev/null && sudo vgcreate -q vgmir $A $B >/dev/null
  sudo lvcreate -q -y --type mirror -m1 --mirrorlog core -n root -L 120M vgmir 2>&1 | head -3
  for i in $(seq 1 90); do s=$(sudo lvs --noheadings -o copy_percent vgmir/root | tr -d ' '); [ "$s" = "100.00" ] && break; sleep 1; done
  sudo mkfs.ext4 -q -F /dev/vgmir/root && sudo mount /dev/vgmir/root /mnt/rf6
  fill rfmir 20
  sudo lvs -a -o lv_name,segtype,copy_percent,devices vgmir | sed 's/^/  /'
  sudo umount /mnt/rf6; sudo vgchange -an vgmir >/dev/null; sudo losetup -d $A $B
  run mir-a -f "$W/mirA.img"; count mir-a.csv rfmir-sudo
  run mir-b -f "$W/mirB.img"; count mir-b.csv rfmir-sudo
  run mir-both -f "$W/mirA.img" -f "$W/mirB.img"; count mir-both.csv rfmir-sudo; count mir-both.csv rfmir-history
  ;;
zipped)
  sudo umount /mnt/rf6 2>/dev/null; sudo vgchange -an vgzip >/dev/null 2>&1; loops zipA.img zipB.img
  rm -rf zipA.img zipB.img zipB.zip zd; truncate -s 200M zipA.img zipB.img
  A=$(sudo losetup -f --show zipA.img); B=$(sudo losetup -f --show zipB.img)
  sudo pvcreate -q -ff -y $A $B >/dev/null && sudo vgcreate -q vgzip $A $B >/dev/null
  sudo lvcreate -q -y -n root -L 150M vgzip $A >/dev/null && sudo lvextend -q -L +150M vgzip/root $B >/dev/null
  sudo mkfs.ext4 -q -F /dev/vgzip/root && sudo mount /dev/vgzip/root /mnt/rf6
  fill rfzip 160
  sudo umount /mnt/rf6; sudo vgchange -an vgzip >/dev/null; sudo losetup -d $A $B
  python3 -c "import zipfile; z=zipfile.ZipFile('zipB.zip','w',zipfile.ZIP_DEFLATED); z.write('zipB.img'); z.close()"
  ls -la zipA.img zipB.zip | awk '{print "  "$5" "$9}'
  run zip-f -f "$W/zipA.img" -f "$W/zipB.zip"; count zip-f.csv rfzip-sudo; count zip-f.csv rfzip-history
  run zip-rev -f "$W/zipB.zip" -f "$W/zipA.img"; count zip-rev.csv rfzip-sudo; count zip-rev.csv rfzip-history
  mkdir -p zd; ln -f zipA.img zd/; ln -f zipB.zip zd/
  run zip-dir -d "$W/zd"; count zip-dir.csv rfzip-sudo; count zip-dir.csv rfzip-history
  ;;
undo)
  sudo umount /mnt/rf6 2>/dev/null; sudo vgchange -an vgmir vgzip >/dev/null 2>&1
  loops mirA.img mirB.img zipA.img zipB.img
  cd "$HOME"; sudo rm -rf "$W"; sudo rmdir /mnt/rf6 2>/dev/null
  echo "loops of this check: $(sudo losetup -a | grep -c '/v6/')"
  ;;
esac
