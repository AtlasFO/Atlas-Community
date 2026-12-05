# Getting `xmount` working alongside GIFT-PPA Plaso

`install.sh` skips `xmount` with a warning whenever Plaso came from the
GIFT PPA (`ppa:gift/stable`) — which is the default on Ubuntu 24.04/22.04.
This page explains why, and gives two ways to close the gap: one that
needs no extra work (you probably already have it), and one that builds
`xmount` from Ubuntu's source package.

## Why it fails

Ubuntu archive's `xmount` package depends on Ubuntu archive's `libewf2`.
GIFT's Plaso (`python3-plaso`/`python3-dfvfs`) hard-depends on GIFT's own,
differently-packaged `libewf` build — same library, incompatible package,
and the two `Conflicts:` with each other:

```
$ sudo apt-get install -y xmount
...
The following packages have unmet dependencies:
 libewf : Conflicts: libewf2 but 20140814-1build3 is to be installed
```

You can have GIFT's Plaso *or* Ubuntu archive's `xmount` installed via
apt, never both. GIFT doesn't publish its own `xmount` build, so there's
no drop-in package to reach for.

## Option 1 — you probably don't need it

`xmount`'s job in Atlas is mounting a disk image (E01/AFF/raw) as a raw
device, or converting between image formats. Without `xmount`, `ewfmount`
and `qemu-img` cover E01 images and virtual-disk containers; neither reads
AFF:

**E01 → raw / NTFS mount** — `ewfmount` (installed from GIFT alongside
Plaso, as `libewf-tools`) does this directly:
```
sudo mkdir -p /mnt/ewf
sudo ewfmount case.E01 /mnt/ewf
# /mnt/ewf/ewf1 is now a raw device-like file
```
Atlas's own `ewf.mount_full_image` / `ewf.ewf_mount` tools already do
exactly this — no `xmount` step involved.

**Container conversion (VMDK/VHD/VHDX/QCOW2/VDI → raw)** — `qemu-img`
(installed by `install.sh` as part of `qemu-utils`) handles this, and is
what Atlas's `img.vmdk_export_raw` already uses:
```
qemu-img convert -O raw case.vmdk case.raw
```
`qemu-img` has no E01 reader: given an E01 it copies the container's own
bytes as if they were the disk. Use `ewfmount` above, which already
exposes an E01 as raw.

**AFF** — neither `ewfmount` nor `qemu-img` has an AFF reader; `xmount`'s
`aff` input does. If you need to mount AFF images, build `xmount` as in
Option 2. If E01 and the container formats above are all you needed
`xmount` for, there's nothing left to fix.

## Option 2 — build real `xmount` from source

If you need AFF images, or live cross-format FUSE mounting (`xmount`'s own
niche — e.g. exposing an E01 as a virtual VDI/VHD/VMDK on the fly), you can
build Ubuntu's own `xmount` source package against GIFT's `libewf-dev`. The
recipe below is for Ubuntu 24.04 with GIFT's PPA already active (the state
`install.sh` leaves your system in). It follows the package's declared build
dependencies and has not been tested end to end; the checks after it tell
you whether your build works.

```
sudo apt-get build-dep xmount      # everything the package declares it needs — see below
```
apt should only install packages here. If it lists anything under
"The following packages will be REMOVED", answer `n`. Then:
```
apt-get source xmount              # unpacks xmount-<version>/ into the current directory
cd xmount-*/ && mkdir build && cd build
cmake ..
make -j"$(nproc)"
sudo make install
```

`build-dep` installs what the package's own build recipe declares: `cmake`,
`pkg-config`, `libewf-dev`, `libfuse-dev`, `libafflib-dev`, `libbfio-dev`,
`libgnutls28-dev`, `zlib1g-dev` and `debhelper`. apt takes GIFT's
`libewf-dev` (a newer version than the archive's, and it needs only GIFT's
`libewf`), so nothing should be downgraded or replaced. Without `build-dep`,
the same by hand:
```
sudo apt-get install build-essential cmake pkg-config libewf-dev libfuse-dev \
  libafflib-dev libbfio-dev libgnutls28-dev zlib1g-dev
```
`libfuse-dev` (the FUSE 2 headers) is not optional: `cmake` stops at
"Could NOT find LibFUSE" without it, and the `fuse`/`fuse3` runtime packages
`install.sh` leaves behind do not provide it. `libewf-dev` matters as much,
but `cmake` does not stop without it: the build finishes without the E01
input, which the first check below catches.

Both `build-dep` and `apt-get source` need the archive's source index. If
either fails with "You must put some 'deb-src' URIs in your sources", enable
it once. Ubuntu 24.04 declares the archive in a deb822 file:
```
sudo sed -i 's/^Types: deb$/Types: deb deb-src/' /etc/apt/sources.list.d/ubuntu.sources
sudo apt-get update
```
Ubuntu 22.04 and older use the one-line format instead:
```
echo "deb-src http://archive.ubuntu.com/ubuntu $(lsb_release -cs) main universe" \
  | sudo tee /etc/apt/sources.list.d/archive-src.list
sudo apt-get update
```

The build should work because GIFT's `libewf-dev` ships the same
header/pkg-config surface (`libewf.h`, `libewf.pc`) as Ubuntu archive's —
`cmake` finds it via pkg-config the same way either way, despite the two
runtime packages being named differently (`libewf` vs `libewf2`) — and
GIFT's `libewf.h` declares every `libewf` call of `xmount`'s E01 input. No
source patch is expected.

### Check the build

Run these with an E01 image of your own (`case.E01` here; name every
segment of a split image, as `case.E??` does):
```
xmount --info
sudo mkdir -p /mnt/x
sudo xmount --in ewf case.E?? --out raw /mnt/x
sudo md5sum /mnt/x/case.dd
ewfverify case.E01
sudo fusermount -u /mnt/x
```
- `xmount --info` must list `- libxmount_input_ewf.so supporting "ewf"`
  under the loaded input libraries. Run as your user, it may print a FUSE
  warning above the list; that is harmless here.
- If you built it for AFF images, the list must also show
  `- libxmount_input_aff.so supporting "aff"`. That input is built only
  when `cmake` finds `libafflib-dev`; the `aaff` entry does not replace it.
- The MD5 that `md5sum` prints for `/mnt/x/case.dd` must equal the MD5
  hash that `ewfverify` calculates for the image.

`xmount` installed this way is **not tracked by `install.sh`'s manifest**
(`uninstall.sh` won't remove it) — it's a manual, out-of-band addition on
your part. The source has no `uninstall` target, so keep the `xmount-*/`
folder: its `build/install_manifest.txt` lists what `make install` wrote.
To remove `xmount` later, run this from the folder where you ran
`apt-get source`:
```
xargs -d '\n' sudo rm -f -- < xmount-*/build/install_manifest.txt
sudo rmdir /usr/local/lib/xmount
```
