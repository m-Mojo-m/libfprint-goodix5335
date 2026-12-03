# libfprint driver for Goodix 27c6:5335 fingerprint sensor

A Linux fingerprint driver for the Goodix 27c6:5335 sensor (Dell XPS 13 9305),
built as an out-of-tree addition to [libfprint](https://gitlab.freedesktop.org/libfprint/libfprint).
Tested on Ubuntu with fprintd; enrol, verify and PAM (sudo, su, screen lock) work.

## Status

- Working: GTLS handshake, encrypted image capture, enrol (8 samples), verify
- Known bug: `identify` is not implemented. Enrol only ONE finger for now: with two or more enrolled, sudo and the lock screen hang until they time out (your password still works as fallback)
- Accuracy is limited by the small 80x88px sensor: expect roughly 30-40% false
  rejects on off-centre placements (retry usually succeeds), and adjacent
  fingers are not reliably told apart
- Not accepted upstream: the driver needs OpenCV (ORB matcher) and OpenSSL,
  which mainline libfprint does not use, so you must build it yourself

## Build

Tested against libfprint commit `66b1ada0d6b509d76ff7f4031ca34777c384d34b`.

Dependencies (Debian/Ubuntu):

```bash
sudo apt install git build-essential meson ninja-build pkg-config \
  libglib2.0-dev libgusb-dev libssl-dev libpixman-1-dev libgudev-1.0-dev \
  libcairo2-dev libnss3-dev libgirepository1.0-dev libopencv-dev \
  systemd-dev
```

Build (clones libfprint, copies in the driver, applies the meson patch):

```bash
git clone https://github.com/m-Mojo-m/libfprint-goodix5335
cd libfprint-goodix5335
./install.sh            # builds in ~/libfprint-goodix5335-build, installs nothing
```

Install into /usr/local (does not touch Ubuntu's own libfprint files):

```bash
sudo ninja -C ~/libfprint-goodix5335-build/builddir install
sudo ldconfig
sudo systemd-hwdb update && sudo udevadm control --reload && sudo udevadm trigger
sudo systemctl restart fprintd
```

Check that fprintd loads this build, then enrol:

```bash
ldd /usr/libexec/fprintd | grep fprint    # expect /usr/local/lib/x86_64-linux-gnu/...
fprintd-enroll
fprintd-verify
```

`PREFIX` and `LIBDIR` can be overridden for `install.sh`.

## Repository layout

- `drivers/goodix5335/`: the driver (LGPL-2.1-or-later)
- `sigfm/`: ORB-based matching wrapper (MIT, see `sigfm/README.md`)
- `patches/`: meson changes that register the driver
- `install.sh`: reproducible build script

## Credits

Written by [Claude](https://claude.ai) (Anthropic's AI assistant) and tested on
real hardware by a human contributor. GTLS handshake, key derivation, image
decode and sensor configuration are adapted from the goodix53x5 driver by
the goodix-fp-linux-dev contributors, also LGPL-2.1.
