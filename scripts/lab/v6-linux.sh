#!/bin/bash
# The reports a Windows host wrote in a compressed folder of a VHDX (plant6.ps1) are deleted
# here, on a copy of the file: nothing gives the freed clusters back as zeros on a plain file.
# Lab only. Leaves ~/rfv6-del.vhdx to be carved; undone with: rm ~/rfv6*.vhdx
set -u
cp ~/rfv6.vhdx ~/rfv6-del.vhdx
off=$(grep -abo $'\xebR\x90NTFS    ' ~/rfv6-del.vhdx | head -1 | cut -d: -f1)
echo "NTFS boot sector at $off"
dev=$(sudo losetup --find --show -o "$off" ~/rfv6-del.vhdx)
sudo mkdir -p /mnt/rfv6
sudo mount -t ntfs-3g "$dev" /mnt/rfv6 || { sudo losetup -d "$dev"; exit 1; }
ls -la /mnt/rfv6/z
sudo rm -f /mnt/rfv6/z/*.wer /mnt/rfv6/z/*.bin
sync
echo "left: $(ls /mnt/rfv6/z | wc -l) file(s)"
sudo umount /mnt/rfv6
sudo losetup -d "$dev"
sudo rmdir /mnt/rfv6
sha256sum ~/rfv6-del.vhdx
echo "loop devices: $(losetup -a | wc -l)"
