#!/bin/bash
# December checks on a Linux lab host, each one a part named by the first argument:
#   lvm     a disk image with two physical volumes, XFS and ext4 logical volumes placed by fstab
#   gone    ext4 and NTFS images where artifacts are written, synced and deleted (no discard)
#   bz2     a folder with a bzip2 log: how many times it is warned about
#   podman  podman installed, containers run as root and as the user, the live root read
#   undo    what the parts left
# Lab only.
W="$HOME/v4"; C="$HOME/caarea-src/target/release/caarea"
mkdir -p "$W"; cd "$W"
count() { printf '  %s : %s\n' "$2" "$(grep -c -- "$2" "$1" 2>/dev/null)"; grep -m1 -- "$2" "$1" 2>/dev/null | cut -c1-260 | sed 's/^/     e.g. /'; }

case "$1" in
lvm)
  sudo umount -R /mnt/rfl 2>/dev/null; sudo vgchange -an rfvg >/dev/null 2>&1; for l in $(sudo losetup -j "$W/lvm.img" | cut -d: -f1); do sudo losetup -d "$l"; done
  rm -f lvm.img; truncate -s 1100M lvm.img
  sudo parted -s lvm.img mklabel gpt mkpart p1 1MiB 350MiB mkpart p2 350MiB 1099MiB
  L=$(sudo losetup -fP --show lvm.img)
  sudo pvcreate -q -ff -y ${L}p1 ${L}p2 >/dev/null && sudo vgcreate -q rfvg ${L}p1 ${L}p2 >/dev/null
  sudo lvcreate -q -y -L 320M -n root rfvg >/dev/null
  sudo lvcreate -q -y -L 100M -n home rfvg >/dev/null
  sudo lvcreate -q -y -l 100%FREE -n var rfvg >/dev/null
  sudo lvs -o lv_name,lv_size,seg_count,devices rfvg | sed 's/^/  /'
  sudo mkfs.xfs -q -f /dev/rfvg/root; sudo mkfs.xfs -q -f /dev/rfvg/var; sudo mkfs.ext4 -q -F /dev/rfvg/home
  sudo mkdir -p /mnt/rfl; sudo mount /dev/rfvg/root /mnt/rfl
  sudo mkdir -p /mnt/rfl/var /mnt/rfl/home /mnt/rfl/etc /mnt/rfl/root
  sudo mount /dev/rfvg/var /mnt/rfl/var; sudo mount /dev/rfvg/home /mnt/rfl/home
  echo rflvm | sudo tee /mnt/rfl/etc/hostname >/dev/null
  echo Europe/Madrid | sudo tee /mnt/rfl/etc/timezone >/dev/null
  printf '/dev/mapper/rfvg-root / xfs defaults 0 0\n/dev/mapper/rfvg-var /var xfs defaults 0 0\nUUID=%s /home ext4 defaults 0 2\n' "$(sudo blkid -s UUID -o value /dev/rfvg/home)" | sudo tee /mnt/rfl/etc/fstab >/dev/null
  printf 'root:x:0:0:root:/root:/bin/bash\nrfu:x:1001:1001::/home/rfu:/bin/bash\n' | sudo tee /mnt/rfl/etc/passwd >/dev/null
  printf '#1765700000\nid; echo rflvm-root-history\n' | sudo tee /mnt/rfl/root/.bash_history >/dev/null
  sudo mkdir -p /mnt/rfl/home/rfu /mnt/rfl/var/log/journal/x /mnt/rfl/var/big
  printf '#1765700100\necho rflvm-home-history\n' | sudo tee /mnt/rfl/home/rfu/.bash_history >/dev/null
  # fill the first physical volume's share of var, so that the logs land on the second
  sudo dd if=/dev/urandom of=/mnt/rfl/var/big/fill bs=1M count=120 status=none
  sudo mkdir -p /mnt/rfl/var/log
  sudo cp /var/log/auth.log /mnt/rfl/var/log/auth.log
  printf 'Dec 14 07:00:01 rflvm sudo:      rfu : TTY=pts/0 ; PWD=/home/rfu ; USER=root ; COMMAND=/usr/bin/echo rflvm-var-sudo\n' | sudo tee -a /mnt/rfl/var/log/auth.log >/dev/null
  sudo cp /var/log/wtmp /mnt/rfl/var/log/wtmp
  J=$(sudo find /var/log/journal -name 'system.journal' | head -1); sudo cp "$J" /mnt/rfl/var/log/journal/x/system.journal
  sudo sync; sudo umount -R /mnt/rfl; sudo vgchange -an rfvg >/dev/null; sudo losetup -d "$L"
  sudo "$C" -f "$W/lvm.img" -o "$W/lvm.csv" --overwrite > "$W/lvm.log" 2>&1; echo "== lvm: exit $?, rows $(($(wc -l < lvm.csv)-1))"
  grep -E 'LVM|XFS|xfs|ext4|fstab|volume|time zone|rror|not |⚠' lvm.log | cut -c1-220 | head -24 | sed 's/^/  | /'
  count lvm.csv rflvm-root-history; count lvm.csv rflvm-home-history; count lvm.csv rflvm-var-sudo
  echo "  hosts: $(cut -d, -f2 lvm.csv | sort | uniq -c | sort -rn | head -4 | tr '\n' ' ')"
  echo "  artifacts: $(cut -d, -f3 lvm.csv | sort | uniq -c | sort -rn | head -12 | tr '\n' ' ')"
  ;;
gone)
  sudo umount /mnt/rfg 2>/dev/null; sudo mkdir -p /mnt/rfg
  # ext4
  rm -f gone-ext4.img; truncate -s 200M gone-ext4.img; mkfs.ext4 -q -F gone-ext4.img
  sudo mount -o loop gone-ext4.img /mnt/rfg
  sudo mkdir -p /mnt/rfg/etc /mnt/rfg/d; echo rfgone | sudo tee /mnt/rfg/etc/hostname >/dev/null; echo UTC | sudo tee /mnt/rfg/etc/timezone >/dev/null
  for i in $(seq 0 59); do printf 'type=SYSCALL msg=audit(17657%05d.260:%d): arch=c000003e syscall=59 success=yes exit=0 items=2 ppid=100 pid=%d auid=1002 uid=1002 comm="rfgoneaud%02d" exe="/usr/bin/rfgoneaud%02d" key="exec"\ntype=EXECVE msg=audit(17657%05d.260:%d): argc=2 a0="rfgoneaud%02d" a1="x"\n' $i $((2000+i)) $((9000+i)) $i $i $i $((2000+i)) $i; done | sudo tee /mnt/rfg/d/audit.log >/dev/null
  for i in $(seq 0 79); do printf '10.9.8.7 - - [14/Dec/2026:07:%02d:%02d +0000] "GET /cgi-bin/rfgoneweb%02d.sh?cmd=id HTTP/1.1" 200 512 "-" "curl/8.0"\n' $((i/60)) $((i%60)) $i; done | sudo tee /mnt/rfg/d/access.log >/dev/null
  for i in $(seq 0 39); do printf '#17657%05d\necho rfgonehist%02d\n' $i $i; done | sudo tee /mnt/rfg/d/.bash_history >/dev/null
  sudo cp /var/log/wtmp /mnt/rfg/d/wtmp; J=$(sudo find /var/log/journal -name 'system.journal' | head -1); sudo cp "$J" /mnt/rfg/d/system.journal
  sudo sync; sudo rm -rf /mnt/rfg/d; sudo sync; sudo umount /mnt/rfg
  sudo "$C" -f "$W/gone-ext4.img" --carve -o "$W/gone-ext4.csv" --overwrite > "$W/gone-ext4.log" 2>&1; echo "== gone ext4: exit $?, rows $(($(wc -l < gone-ext4.csv)-1))"
  grep -E 'carved|Carv|rror' gone-ext4.log | cut -c1-300 | head -6 | sed 's/^/  | /'
  count gone-ext4.csv rfgoneaud; count gone-ext4.csv rfgoneweb; count gone-ext4.csv rfgonehist
  echo "  artifacts: $(cut -d, -f3 gone-ext4.csv | sort | uniq -c | sort -rn | head -10 | tr '\n' ' ')"
  # NTFS
  rm -f gone-ntfs.img; truncate -s 200M gone-ntfs.img; mkfs.ntfs -q -F -Q gone-ntfs.img >/dev/null
  sudo mount -t ntfs-3g -o loop gone-ntfs.img /mnt/rfg || sudo ntfs-3g gone-ntfs.img /mnt/rfg
  sudo mkdir -p /mnt/rfg/d
  sudo python3 - <<'EOF'
import datetime, struct
t0 = datetime.datetime(2026, 12, 14, 5, 0, 0)
def w(name, text, bom=False):
    open('/mnt/rfg/d/' + name, 'wb').write((b'\xff\xfe' if bom else b'') + text.encode('utf-16-le'))
w('PcaGeneralDb0.txt', ''.join('C:\\Users\\Public\\rfgonepca%03d.exe|%s\r\n' % (i, (t0 + datetime.timedelta(seconds=7 * i)).strftime('%Y-%m-%d %H:%M:%S.000')) for i in range(200)))
w('MPLog-20261214-000000.log', ''.join('%s ProcessImageName: rfgonemp%03d.exe, Pid: %d, TotalTime: 12, Count: 3, MaxTime: 4, MaxTimeFile: \\Device\\HarddiskVolume3\\x, EstimatedImpact: 2%%\r\n' % ((t0 + datetime.timedelta(seconds=11 * i)).strftime('%Y-%m-%dT%H:%M:%S.000Z'), i, 4000 + i) for i in range(100)))
ft = int((t0 - datetime.datetime(1601, 1, 1)).total_seconds()) * 10**7
for n in range(3):
    app = 'rfgonewer%d.exe' % n
    lines = ['Version=1', 'EventType=APPCRASH', 'EventTime=%d' % (ft + n * 10**7), 'ReportType=2', 'Consent=1', 'Sig[0].Name=Application Name', 'Sig[0].Value=' + app, 'Sig[1].Name=Application Version', 'Sig[1].Value=1.0.0.0', 'Sig[2].Name=Fault Module Name', 'Sig[2].Value=rfmod.dll', 'Sig[3].Name=Exception Code', 'Sig[3].Value=c0000005', 'FriendlyEventName=Stopped working', 'ConsentKey=APPCRASH', 'AppName=' + app, 'AppPath=C:\\Users\\Public\\' + app, 'NsPartner=windows', 'NsGroup=windows8', 'ApplicationIdentity=00000000000000000000000000000000']
    w('Report%d.wer' % n, '\r\n'.join(lines) + '\r\n', bom=True)
EOF
  sudo sync; ls -la /mnt/rfg/d | sed 's/^/  /' | tail -5; sudo rm -rf /mnt/rfg/d; sudo sync; sudo umount /mnt/rfg
  sudo "$C" -f "$W/gone-ntfs.img" --carve -o "$W/gone-ntfs.csv" --overwrite > "$W/gone-ntfs.log" 2>&1; echo "== gone ntfs: exit $?, rows $(($(wc -l < gone-ntfs.csv)-1))"
  grep -E 'carved|Carv|rror' gone-ntfs.log | cut -c1-300 | head -6 | sed 's/^/  | /'
  count gone-ntfs.csv rfgonepca; count gone-ntfs.csv rfgonemp; count gone-ntfs.csv rfgonewer
  ;;
bz2)
  rm -rf bz; mkdir -p bz/etc bz/var/log; echo rfbz > bz/etc/hostname
  sudo cat /var/log/auth.log > bz/var/log/auth.log; cp bz/var/log/auth.log bz/var/log/auth.log.1; bzip2 bz/var/log/auth.log.1
  "$C" -d "$W/bz" -o "$W/bz.csv" --overwrite > "$W/bz.log" 2>&1; echo "== bz2: exit $?, rows $(($(wc -l < bz.csv)-1))"
  grep -i -E 'bz2|bzip' bz.log | cut -c1-260 | sed 's/^/  | /'
  ;;
podman)
  command -v podman >/dev/null || { sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq podman >/dev/null 2>&1; }
  podman --version
  sudo podman rm -f rfpodroot >/dev/null 2>&1; podman rm -f rfpoduser >/dev/null 2>&1
  sudo podman run -d --name rfpodroot docker.io/library/alpine:3.19 sleep 900 2>&1 | tail -1
  podman run -d --name rfpoduser docker.io/library/alpine:3.19 sleep 900 2>&1 | tail -1
  sudo podman ps -a --format '{{.Names}} {{.Image}} {{.Status}}' | sed 's/^/  root: /'; podman ps -a --format '{{.Names}} {{.Image}} {{.Status}}' | sed 's/^/  user: /'
  sudo find /var/lib/containers /home/*/.local/share/containers -name containers.json 2>/dev/null | sed 's/^/  file: /'
  sudo sync
  DEV=$(findmnt -n -o SOURCE /)
  sudo "$C" -f "$DEV" -o "$W/pod.csv" --overwrite > "$W/pod.log" 2>&1; echo "== podman live $DEV: exit $?, rows $(($(wc -l < pod.csv)-1))"
  grep -i -E 'podman|container|rror' pod.log | cut -c1-240 | head -8 | sed 's/^/  | /'
  count pod.csv rfpodroot; count pod.csv rfpoduser
  grep -i 'rfpod' pod.csv | cut -d, -f3 | sort | uniq -c | sed 's/^/  /'
  ;;
undo)
  sudo podman rm -f rfpodroot >/dev/null 2>&1; podman rm -f rfpoduser >/dev/null 2>&1
  sudo umount -R /mnt/rfl 2>/dev/null; sudo umount /mnt/rfg 2>/dev/null; sudo vgchange -an rfvg >/dev/null 2>&1
  for l in $(sudo losetup -j "$W/lvm.img" | cut -d: -f1); do sudo losetup -d "$l"; done
  sudo rm -rf "$W" /mnt/rfl /mnt/rfg; echo undone
  ;;
esac
