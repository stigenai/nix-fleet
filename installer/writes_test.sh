#!/usr/bin/env bash
set -euo pipefail
[ "$EUID" != 0 ] || { echo "Run the installer test as a non-root user." >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
bash=$(command -v bash)
fail() { echo "FAIL: $1" >&2; cat "$t/out" >&2; exit 1; }

mkdir "$t/bin"
stub() { printf '#!%s\n%s\n' "$bash" "$2" >"$t/bin/$1"; }
for c in apt-get chmod cp dd install lsblk mdadm mkfs.ext4 mkfs.fat mkfs.vfat \
  mount partprobe readlink rm sgdisk sleep udevadm umount wipefs zfs zgenhostid zpool; do
  stub "$c" ""
done
stub blkid 'echo uuid'
# Read stdin so the passphrase pipe can close normally.
stub cryptsetup 'cat >/dev/null'
stub chroot 'echo root.keyfile'
# shellcheck disable=SC2016 # The stub expands $4 when it runs.
stub debootstrap 'mkdir -p "$4/etc/apt/sources.list.d" "$4/tmp" "$4/boot/grub"
: >"$4/boot/initrd.img-1"
echo "linux root=ZFS=rpool" >"$4/boot/grub/grub.cfg"'
stub efibootmgr "echo 'BootOrder: 0003,0001,0002
Boot0001* ubuntu (A)
Boot0002* ubuntu-b \\EFI\\ubuntu-b\\shimx64.efi'"
chmod +x "$t"/bin/*
for c in awk basename cat cut date echo grep head ls mkdir paste sed tr xargs; do
  ln -s "$(type -P "$c")" "$t/bin/$c"
done

check() {
  local script=$1 root
  shift
  root=$(mktemp -d "$t/root.XXXX")
  mkdir "$root/root"
  # ponytail: Rewrite the known host paths and block device tests in a copy.
  # Use a filesystem sandbox if the installers need more host paths.
  sed -E 's#/(target|root/)#./\1#g; s#\[ (! )?-b #[ \1-n #' "$here/$script" >"$root/script.sh"
  (cd "$root" && env -i PATH="$t/bin" "$@" "$bash" script.sh </dev/null >"$t/out" 2>&1) ||
    fail "$script $* stopped"
  printf '[Unit]\nAfter=zfs-mount.service\n' |
    diff - "$root/target/etc/systemd/system/systemd-journal-flush.service.d/10-zfs-mount.conf" ||
    fail "$script $*: the journal flush drop-in"
}

check hyperscale-install.sh DISK_A=/nodev/a DISK_B=/nodev/b HOST=h MAC=m SSH_KEY=k
check zfs-partition.sh DISK=/nodev/a ENCRYPT=0
check zfs-partition.sh DISK=/nodev/a ENCRYPT=1 LUKS_PASSPHRASE=p
echo "writes_test: ok"
