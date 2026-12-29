.PHONY: docs rust-docs rust-docs-nightly docs-serve docs-legacy-serve gh-pages web-debugger arduino-test \
	fuzz fuzz-build fuzz-check fuzz-seeds fuzz-min fuzz-coverage fuzz-smoke \
	site site-serve site-check site-test site-preview \
	regions-fetch regions-update regions-update-check regions-build \
	regions-build-fixture regions-check regions-test regions-diff \
	regions-map regions-map-check regions-stage regions-map-serve \
	gh-pages-site gh-pages-with-regions \
	build-wio-tracker-l1 flash-wio-tracker-l1 \
	build-sensecap-solar flash-sensecap-solar flash-ble-sensecap-solar \
	build-xiao-nrf52 flash-xiao-nrf52 flash-ble-xiao-nrf52 \
	install-ble-dfu-setup scan-ble-dfu ble-dfu-check \
	build-t1000e flash-t1000e-serial \
	build-techo flash-techo flash-techo-serial \
	build-heltec-v3 flash-heltec-v3 \
	build-heltec-v3-bridge flash-heltec-v3-bridge \
	build-heltec-v4 flash-heltec-v4 \
	build-heltec-v2 flash-heltec-v2 \
	build-tbeam-supreme flash-tbeam-supreme \
	build-tlora-pager flash-tlora-pager \
	build-xiao-esp32s3 flash-xiao-esp32s3 \
	build-tdeck flash-tdeck crate-notices crate-notices-check \
	android-crate-notices android-crate-notices-check \
	build-tdeck-keyboard flash-tdeck-keyboard backup-tdeck-keyboard test-tdeck-keyboard \
	esp-toolchain-check espflash-check build-all-firmware \
	dfu-zip-techo dfu-zip-t1000e dfu-zip-sensecap-solar \
	dfu-zip-wio-tracker-l1 dfu-zip-xiao-nrf52 \
	merged-bin-heltec-v3 merged-bin-heltec-v3-bridge merged-bin-heltec-v4 \
	merged-bin-tbeam-supreme merged-bin-tlora-pager \
	merged-bin-xiao-esp32s3 \
	release-artifacts release-stage release-publish release-mirror \
	one-off-artifacts one-off-mirror \
	ios-mobile-core ios-strings ios-archive ios-upload \
	android-mobile-core android-debug android-release android-bundle android-sign-bundle android-upload-keys android-ykcs11-cfg android-test \
	android-install android-avd android-emulator android-connected-test android-notification-ask-test android-shots android-bridge android-bridge-config \
	android-ble-peripheral android-ble-device ble-test-peripheral-check ble-test-vectors \
	build-simulator-communicator run-simulator-communicator \
	run-simulator-communicator-demo simulator-communicator-tours \
	compare-simulator-communicator-tours \
	install-umshctl install-umsh-bridge install-dissector install-extcap \
	install-colorfilters clean-workspaces

# ─── Firmware build / flash ──────────────────────────────────────────────────
#
# Each firmware target is built from inside its own directory so the
# per-firmware `.cargo/config.toml` (target triple + linker flags) is
# picked up. Running cargo with `--manifest-path` from the workspace
# root silently skips those flags and produces a broken ELF.
#
# `build-*` targets emit the `.uf2` alongside the ELF, packed with the
# board's base address and family ID (see the BOARDS dict in
# scripts/firmware_image.py). Building is what produces a flashable
# artifact—the same one a release attaches and the web flasher will
# serve—so `flash-*` only copies it to the bootloader volume. That
# needs no toolchain beyond Rust and Python.
#
# The device must be in DFU mode before `flash-*` (1200-baud touch,
# double-tap reset, or the board's own button gesture—the T1000-E
# wants the user button held while USB power is cycled twice, not held
# through a single plug-in).
#
# `flash-<board>` flashes the **shipping image** for that board: a
# repeater and a companion radio are the same image holding different
# property values (docs/firmware-architecture.md).

TARGET_DIR := target/thumbv7em-none-eabihf/release

# Cargo appends the generated path remaps to each board's linker flags.
NRF_CARGO_FLAGS := --config ../../target/nrf52-paths.toml

# Release staging. `VERSION` is the release *tag*—`fw-2026.08.01`, never the
# bare number—and it defaults to the tag on HEAD, so cutting a release takes
# no argument at all:
#
#     git tag -a fw-2026.08.01        # subject, blank line, release notes
#     make release-artifacts
#
# Deriving it rather than asking for it is the point: the tag already is the
# version, and the guards below already insist HEAD sits on it, so restating
# it by hand adds nothing except a way to disagree with yourself.
#
# `ifndef` rather than `?=` so the git call runs once at parse time instead of
# on every expansion; a VERSION= on the command line is already set by then
# and wins. Off a tag it falls back to `dev`, which keeps the convert-only
# targets usable on the bench and is rejected by every release target.
ifndef VERSION
VERSION := $(shell git describe --tags --exact-match --match 'fw-*' 2>/dev/null || echo dev)
endif
RELEASE_TAG = $(VERSION)

# The bare version, which is what lands in filenames, the manifest, and the
# mirror paths. `fw-` exists to namespace git refs so `git describe
# --match 'fw-*'` cannot pick up a future crate or app tag; nothing outside
# the ref namespace needs it, and `umsh-t1000e-fw-2026.08.01.uf2` reads badly.
FW_VERSION = $(patsubst fw-%,%,$(VERSION))
FW_DIR = target/firmware-release/$(FW_VERSION)

# Release targets take the tag form and nothing else. A bare `2026.08.01`
# would otherwise look plausible and then miss the tag by one prefix.
define require-release-tag
	@case "$(VERSION)" in fw-*) ;; *) \
		echo "VERSION must be a release tag, e.g. VERSION=fw-2026.08.01 (got \"$(VERSION)\")"; \
		echo "or tag HEAD and drop the argument entirely:"; \
		echo "    git tag -a fw-2026.08.01"; \
		exit 1 ;; esac
endef

# The tag's description—its message past the subject line—which is what the
# GitHub Release carries as its notes. A signature, if any, is not part of it.
RELEASE_NOTES = git for-each-ref --format='%(contents:body)' refs/tags/$(RELEASE_TAG)

# The version the firmware reports as PROP_DEV_VERSION. Empty for ordinary
# builds, which makes each build.rs fall back to `git describe`;
# release-artifacts sets it to the tag.
#
# It has to travel through the environment because that is what cargo can
# watch: build.rs declares `rerun-if-env-changed=UMSH_FW_VERSION`, so
# changing it forces the rebuild. Creating a tag, by contrast, touches
# neither HEAD nor any ref build.rs depends on—without this, tagging and
# then packaging would quietly ship the pre-tag binary.
UMSH_FW_VERSION ?=
export UMSH_FW_VERSION

# The five boards that ship a UF2 and a DFU package.
RELEASE_BOARDS_NRF52 = techo t1000e sensecap-solar wio-tracker-l1 xiao-nrf52

.PHONY: nrf52-paths
$(addprefix build-,$(RELEASE_BOARDS_NRF52)): nrf52-paths
nrf52-paths:
	python3 scripts/nrf52_paths.py $(RELEASE_BOARDS_NRF52)

# The Espressif images, which ship a merged `.bin` instead: no UF2
# bootloader, so no family id or app base, and a different artifact
# entirely. These are ESP32-S3, which `merged-bin-%` assumes. heltec-v2 is
# not here—it is a classic ESP32 and has no working image yet.
# heltec-v3-bridge is a second image for the Heltec V3, not another board.
RELEASE_BOARDS_ESP32 = heltec-v3 heltec-v3-bridge heltec-v4 tbeam-supreme \
	tlora-pager tdeck xiao-esp32s3

build-techo:
	cd firmware/techo && cargo build --release $(NRF_CARGO_FLAGS)
	scripts/mkimage.py --board techo --hex $(TARGET_DIR)/firmware-techo

flash-techo: build-techo
	scripts/flash.py --board techo --copy-default \
		$(TARGET_DIR)/firmware-techo.uf2

build-wio-tracker-l1:
	cd firmware/wio-tracker-l1 && cargo build --release $(NRF_CARGO_FLAGS)
	scripts/mkimage.py --board wio-tracker-l1 --hex $(TARGET_DIR)/firmware-wio-tracker-l1

flash-wio-tracker-l1: build-wio-tracker-l1
	scripts/flash.py --board wio-tracker-l1 --copy-default \
		$(TARGET_DIR)/firmware-wio-tracker-l1.uf2

# Serial DFU goes straight to adafruit-nrfutil—there is nothing for us
# to add. pip installs it outside PATH on macOS, so override NRFUTIL with
# a full path if the bare name does not resolve. `--dev-type` is
# arbitrary but must be non-zero: the bootloader ignores it, the tool
# rejects packages without it.
DFU_SERIAL_PORT ?= /dev/tty.usbmodem1101
NRFUTIL ?= adafruit-nrfutil

# SoftDevice firmware IDs, passed as `--sd-req` so a package refuses to
# install on a board running a different SoftDevice. adafruit-nrfutil
# defaults to 0xFFFE ("any"), which is fine for a zip you built yourself
# thirty seconds ago and wrong for one published on the internet: the app
# base address differs with the SoftDevice (0x26000 under 6.1.1, 0x27000
# under 7.3.0), so the wrong image lands at the wrong offset. This is what
# stops that.
#
# Named by SoftDevice rather than by board because that is what the value
# actually identifies—which board uses which is a property of the board's
# `base` in scripts/firmware_image.py, and of `softdevice` in
# site/data/hardware.toml.
SD_REQ_S140_6_1_1 := 0x00B6
SD_REQ_S140_7_3_0 := 0x0123

# Package only: $(1) is the ELF path without extension (mkimage.py wrote
# $(1).hex next to it), $(2) the SoftDevice requirement, $(3) the output
# zip. Separate from dfu-serial so a release can produce the package
# without a board attached.
define dfu-genpkg
	@mkdir -p $(dir $(3))
	$(NRFUTIL) dfu genpkg --dev-type 0x0052 --sd-req $(2) \
		--application $(1).hex $(3)
endef

define dfu-serial
	$(call dfu-genpkg,$(1),$(2),$(1).zip)
	$(NRFUTIL) --verbose dfu serial -pkg $(1).zip \
		-p $(DFU_SERIAL_PORT) -b 115200
endef

# SenseCAP Solar Node P1-Pro. Same UF2/DFU posture as the Wio Tracker
# (Seeed XIAO nRF52840 bootloader, UF2 mass-storage drive). The board
# preset in scripts/firmware_image.py is EXPECTED pending Phase 0 confirmation of
# the family ID and volume name.
build-sensecap-solar:
	cd firmware/sensecap-solar && cargo build --release $(NRF_CARGO_FLAGS)
	scripts/mkimage.py --board sensecap-solar --hex $(TARGET_DIR)/firmware-sensecap-solar

flash-sensecap-solar: build-sensecap-solar
	scripts/flash.py --board sensecap-solar --copy-default \
		$(TARGET_DIR)/firmware-sensecap-solar.uf2

# Seeed XIAO nRF52840 + Wio-SX1262 Kit. The OTAFIX bootloader mounts its
# DFU volume as XIAO-BOOT; retail units on Seeed's original bootloader
# mount as XIAO-SENSE. --copy-default takes either, and warns on the old
# one. The image is packed with the generic 0xADA52840 family, which both
# accept—a wrong-family UF2 is copied with no error and silently not
# written.
build-xiao-nrf52:
	cd firmware/xiao-nrf52 && cargo build --release $(NRF_CARGO_FLAGS)
	scripts/mkimage.py --board xiao-nrf52 --hex $(TARGET_DIR)/firmware-xiao-nrf52

flash-xiao-nrf52: build-xiao-nrf52
	scripts/flash.py --board xiao-nrf52 --copy-default \
		$(TARGET_DIR)/firmware-xiao-nrf52.uf2

# Native Bluetooth upload to a board already in BLE DFU. The optional
# uploader environment is separate from firmware build dependencies.
# Setup: make install-ble-dfu-setup. Select the bootloader UUID/address from
# `make scan-ble-dfu`, not the application's Bluetooth identity.
DFU_BLE_SETUP_PYTHON ?= python3
DFU_BLE_VENV ?= $(CURDIR)/target/ble-dfu/venv
DFU_BLE_PYTHON ?= $(DFU_BLE_VENV)/bin/python
DFU_BLE_UPLOADER ?= $(CURDIR)/target/ble-dfu/nrf_dfu_py
DFU_BLE_ADDRESS ?=
DFU_BLE_REVISION := 409e4b75d55c8d75859022217dfba0db33730f16

install-ble-dfu-setup:
	"$(DFU_BLE_SETUP_PYTHON)" -c 'import sys; sys.exit("BLE DFU setup requires Python 3.10 or newer; set DFU_BLE_SETUP_PYTHON" if sys.version_info < (3, 10) else 0)'
	@if ! test -d "$(DFU_BLE_UPLOADER)/.git"; then \
		git clone --no-checkout https://github.com/recrof/nrf_dfu_py.git "$(DFU_BLE_UPLOADER)" || exit $$?; \
		git -C "$(DFU_BLE_UPLOADER)" checkout --detach $(DFU_BLE_REVISION) || exit $$?; \
	fi
	@test "$$(git -C "$(DFU_BLE_UPLOADER)" rev-parse HEAD)" = "$(DFU_BLE_REVISION)" || { \
		echo "Existing BLE uploader is at another revision; move it aside or set DFU_BLE_UPLOADER to a new directory"; exit 1; }
	@git -C "$(DFU_BLE_UPLOADER)" diff --quiet HEAD -- || { \
		echo "Existing BLE uploader has local changes; move it aside or set DFU_BLE_UPLOADER to a new directory"; exit 1; }
	"$(DFU_BLE_SETUP_PYTHON)" -m venv "$(DFU_BLE_VENV)"
	"$(DFU_BLE_VENV)/bin/python" -m pip install bleak==3.0.2
	$(MAKE) ble-dfu-check

ble-dfu-check:
	@command -v "$(DFU_BLE_PYTHON)" >/dev/null || { \
		echo "Set up the BLE uploader first: make install-ble-dfu-setup"; exit 1; }
	"$(DFU_BLE_PYTHON)" tools/ble-dfu/flash.py --upstream "$(DFU_BLE_UPLOADER)" check

scan-ble-dfu: ble-dfu-check
	"$(DFU_BLE_PYTHON)" tools/ble-dfu/flash.py --upstream "$(DFU_BLE_UPLOADER)" scan

flash-ble-xiao-nrf52 flash-ble-sensecap-solar: flash-ble-%: ble-dfu-check
	@test -n "$(DFU_BLE_ADDRESS)" || { \
		echo "Set DFU_BLE_ADDRESS to the bootloader UUID/address from make scan-ble-dfu"; exit 1; }
	$(MAKE) dfu-zip-$*
	"$(DFU_BLE_PYTHON)" tools/ble-dfu/flash.py --upstream "$(DFU_BLE_UPLOADER)" \
		flash "$(FW_DIR)/umsh-$*-$(FW_VERSION)-dfu.zip" --address "$(DFU_BLE_ADDRESS)"

build-t1000e:
	cd firmware/t1000e && cargo build --release $(NRF_CARGO_FLAGS)
	scripts/mkimage.py --board t1000e --hex $(TARGET_DIR)/firmware-t1000e

flash-t1000e: build-t1000e
	scripts/flash.py --board t1000e --copy-default \
		$(TARGET_DIR)/firmware-t1000e.uf2

# For a board already sitting in DFU. The board has exactly two ways in—hold
# the user button while cycling USB power twice, or trigger it from software—
# and either one lands in the Adafruit bootloader, which presents the T1000-E
# volume *and* a CDC serial port. `flash-t1000e` uses the former, this the
# latter; both work whichever way the board got there. The bootloader's port is
# not the one the application enumerates, so pass it explicitly:
#
#     make flash-t1000e-serial DFU_SERIAL_PORT=/dev/cu.usbmodem<N>
flash-t1000e-serial: build-t1000e
	$(call dfu-serial,$(TARGET_DIR)/firmware-t1000e,$(SD_REQ_S140_7_3_0))

# The T-Echo's counterpart. Double-tapping reset puts it in the Adafruit
# bootloader, which presents the TECHOBOOT volume *and* a CDC serial port—
# `flash-techo` uses the former, this the latter. The port is not the one
# the application enumerates, so pass it explicitly:
#
#     make flash-techo-serial DFU_SERIAL_PORT=/dev/cu.usbmodem<N>
#
# This is also what exercises the S140 6.1.1 SoftDevice requirement, which
# no other target does.
flash-techo-serial: build-techo
	$(call dfu-serial,$(TARGET_DIR)/firmware-techo,$(SD_REQ_S140_6_1_1))

# ─── Release artifact conversion ─────────────────────────────────────────────
#
# Convert-only counterparts to the flash-* targets, writing into $(FW_DIR)
# under the release filenames. `release-artifacts` drives all of them; they
# are also the way to get a DFU package or a merged ESP32 image onto the
# bench without flashing anything.
#
# There is deliberately no `uf2-<board>` here: `build-<board>` already
# writes the UF2, and the release copies that exact file rather than
# converting a second time.

dfu-zip-techo: build-techo
	$(call dfu-genpkg,$(TARGET_DIR)/firmware-techo,$(SD_REQ_S140_6_1_1),$(FW_DIR)/umsh-techo-$(FW_VERSION)-dfu.zip)

dfu-zip-t1000e: build-t1000e
	$(call dfu-genpkg,$(TARGET_DIR)/firmware-t1000e,$(SD_REQ_S140_7_3_0),$(FW_DIR)/umsh-t1000e-$(FW_VERSION)-dfu.zip)

dfu-zip-sensecap-solar: build-sensecap-solar
	$(call dfu-genpkg,$(TARGET_DIR)/firmware-sensecap-solar,$(SD_REQ_S140_7_3_0),$(FW_DIR)/umsh-sensecap-solar-$(FW_VERSION)-dfu.zip)

dfu-zip-wio-tracker-l1: build-wio-tracker-l1
	$(call dfu-genpkg,$(TARGET_DIR)/firmware-wio-tracker-l1,$(SD_REQ_S140_7_3_0),$(FW_DIR)/umsh-wio-tracker-l1-$(FW_VERSION)-dfu.zip)

dfu-zip-xiao-nrf52: build-xiao-nrf52
	$(call dfu-genpkg,$(TARGET_DIR)/firmware-xiao-nrf52,$(SD_REQ_S140_7_3_0),$(FW_DIR)/umsh-xiao-nrf52-$(FW_VERSION)-dfu.zip)

# ─── ESP32 firmware (firmware-esp32/ sibling workspace) ──────────────────────
#
# Espressif boards build from the excluded sibling workspace, which
# carries its own `rust-toolchain.toml` (channel = "esp", via espup).
# Each firmware is built from inside its own directory so its
# `.cargo/config.toml` (target triple + chip-quirk env overrides) is
# picked up—`-p` from the workspace root picks a wrong target.
# Flashing goes through the ROM serial bootloader via espflash over the
# board's USB port (a CP2102 bridge on the Heltec V2 and V3, the
# chip's own USB-Serial-JTAG elsewhere)—no UF2/DFU machinery, and the flasher cannot
# be bricked.
# `flash-*` targets stay attached as a serial monitor after flashing;
# override port autodetection with: make ... ESPFLASH_PORT=/dev/cu.usbserial-<N>

ESP32_TARGET_DIR := firmware-esp32/target/xtensa-esp32-none-elf/release
ESP32S3_TARGET_DIR := firmware-esp32/target/xtensa-esp32s3-none-elf/release
ESPFLASH_PORT ?=
ESP32_CARGO_FLAGS ?=
ESPFLASH_PORT_ARG = $(if $(ESPFLASH_PORT),--port $(ESPFLASH_PORT),)
# Shared UMSH partition table. Carries the 64 KB `umsh` data partition that
# umsh_bsp_esp32::flash_store looks up by label at boot; without it the
# firmware cannot find its storage region. Flashing the table rewrites the
# layout, so a board previously flashed with the espflash default table
# loses whatever lived past the old factory partition.
ESPFLASH_PARTITIONS = --partition-table firmware-esp32/partitions-umsh.csv
# A board whose image outgrows the shared table has its own, laid out over
# its whole flash. The flash size goes into the bootloader header, which
# bounds every flash access the firmware makes. Every other board gets
# the shared table and the 4 MB it is laid out for.
ESPFLASH_COMMUNICATOR_LAYOUT = --partition-table firmware-esp32/partitions-umsh-communicator.csv -s 16mb
ESPFLASH_LAYOUT_tlora-pager = $(ESPFLASH_COMMUNICATOR_LAYOUT)
ESPFLASH_LAYOUT_tdeck = $(ESPFLASH_COMMUNICATOR_LAYOUT)
esp32_layout = $(or $(ESPFLASH_LAYOUT_$(1)),$(ESPFLASH_PARTITIONS) -s 4mb)

# espup writes this on install; it puts the Xtensa GCC binaries on PATH and
# points LIBCLANG_PATH at the Xtensa clang, without which the build fails in
# a way that looks nothing like its cause. Sourcing it here rather than
# expecting it in the caller's shell is what lets `release-artifacts` build
# every board in one invocation. Guarded, so a machine that installed the
# toolchain some other way is unaffected. (Unrelated to the "don't set
# LIBCLANG_PATH" rule in CLAUDE.md, which is about the nRF52 workspace's
# bindgen; the Xtensa toolchain genuinely needs it.)
ESP_EXPORT ?= $(HOME)/export-esp.sh
ESP_ENV = if [ -f $(ESP_EXPORT) ]; then . $(ESP_EXPORT); fi;

# Neither the Xtensa toolchain nor espflash comes with a normal Rust install,
# and neither announces itself when missing: cargo dies inside rustup with
# "toolchain 'esp' is not installed" and no mention of espup, and a missing
# espflash surfaces as make reporting "No such file or directory" about a
# recipe line. Both are one-time per-machine setup, so the ESP32 targets ask
# first and print what to run. Each check is also a target in its own right—
# `make esp-toolchain-check` answers "is this machine set up?" without
# building anything.
ESP_SETUP_URL = firmware-esp32/README.md
# esp-radio needs the fork at least this new; older forks fail in the
# dependency graph rather than at the toolchain.
ESP_MIN_RUSTC = 1.95

esp-toolchain-check:
	@rustup run esp rustc --version >/dev/null 2>&1 || { \
		printf '%s\n' \
			'' \
			'The `esp` rustup toolchain is not installed.' \
			'' \
			'Espressif boards build with the Xtensa Rust fork, which rustup does' \
			'not carry. Install it once per machine:' \
			'' \
			'    cargo install espup espflash' \
			'    espup install' \
			'' \
			"See $(ESP_SETUP_URL)." \
			'' >&2; \
		exit 1; }
	@have=$$(rustup run esp rustc --version | cut -d' ' -f2 | cut -d- -f1); \
	if [ "$$(printf '%s\n%s\n' "$(ESP_MIN_RUSTC)" "$$have" | sort -V | head -1)" != "$(ESP_MIN_RUSTC)" ]; then \
		printf '%s\n' \
			'' \
			"Warning: the esp toolchain is rustc $$have; esp-radio wants >= $(ESP_MIN_RUSTC)." \
			'If the build fails resolving esp-* crates, refresh it with:' \
			'' \
			'    espup update' \
			'' >&2; \
	fi

espflash-check:
	@command -v espflash >/dev/null 2>&1 || { \
		printf '%s\n' \
			'' \
			'espflash is not on PATH.' \
			'' \
			'Espressif boards are flashed through the ROM serial bootloader by' \
			'espflash, which installs from crates.io:' \
			'' \
			'    cargo install espflash' \
			'' \
			"See $(ESP_SETUP_URL)." \
			'' >&2; \
		exit 1; }

build-heltec-v3: esp-toolchain-check
	$(ESP_ENV) cd firmware-esp32/firmware/heltec-v3 && cargo build --release $(ESP32_CARGO_FLAGS)
	$(ESP_ENV) python3 scripts/check_xtensa_stack.py $(ESP32S3_TARGET_DIR)/firmware-heltec-v3

flash-heltec-v3: espflash-check build-heltec-v3
	espflash flash --monitor $(ESPFLASH_PORT_ARG) $(ESPFLASH_PARTITIONS) \
		$(ESP32S3_TARGET_DIR)/firmware-heltec-v3

# The Heltec V3 with Wi-Fi and the bridge client in place of Bluetooth.
# The TLS handshake runs on the main stack, as on the T-Beam.
build-heltec-v3-bridge: esp-toolchain-check
	$(ESP_ENV) cd firmware-esp32/firmware/heltec-v3-bridge && cargo build --release $(ESP32_CARGO_FLAGS)
	$(ESP_ENV) python3 scripts/check_xtensa_stack.py $(ESP32S3_TARGET_DIR)/firmware-heltec-v3-bridge --reserve 20480

flash-heltec-v3-bridge: espflash-check build-heltec-v3-bridge
	espflash flash --monitor $(ESPFLASH_PORT_ARG) $(ESPFLASH_PARTITIONS) \
		$(ESP32S3_TARGET_DIR)/firmware-heltec-v3-bridge

# The T-Beam's shape: BLE, Wi-Fi coex, and PSRAM.
build-heltec-v4: esp-toolchain-check
	$(ESP_ENV) cd firmware-esp32/firmware/heltec-v4 && cargo build --release $(ESP32_CARGO_FLAGS)
	$(ESP_ENV) python3 scripts/check_xtensa_stack.py $(ESP32S3_TARGET_DIR)/firmware-heltec-v4 --reserve 20480

# Native USB, with no auto-reset circuit: firmware that is asleep, or that
# has taken over the USB pins, needs download mode by hand (hold PRG, tap
# RST, release PRG).
flash-heltec-v4: espflash-check build-heltec-v4
	espflash flash --monitor $(ESPFLASH_PORT_ARG) $(ESPFLASH_PARTITIONS) \
		$(ESP32S3_TARGET_DIR)/firmware-heltec-v4

build-heltec-v2: esp-toolchain-check
	$(ESP_ENV) cd firmware-esp32/firmware/heltec-v2 && cargo build --release

flash-heltec-v2: espflash-check build-heltec-v2
	espflash flash --monitor $(ESPFLASH_PORT_ARG) $(ESPFLASH_PARTITIONS) \
		$(ESP32_TARGET_DIR)/firmware-heltec-v2

# The communicator's boards check a 32 KiB reserve over each frame, the
# room main.rs keeps on the main stack for nested calls (see its heap). The
# check also reports what the device task's construction leaves, the
# tightest bound.
build-tlora-pager: esp-toolchain-check
	$(ESP_ENV) cd firmware-esp32/firmware/tlora-pager && cargo build --release $(ESP32_CARGO_FLAGS)
	$(ESP_ENV) python3 scripts/check_xtensa_stack.py $(ESP32S3_TARGET_DIR)/firmware-tlora-pager --reserve 32768 --communicator

flash-tlora-pager: espflash-check build-tlora-pager
	espflash flash --before usb-reset --after watchdog-reset $(ESPFLASH_PORT_ARG) $(ESPFLASH_LAYOUT_tlora-pager) \
		$(ESP32S3_TARGET_DIR)/firmware-tlora-pager

# Main constructs the device task through a nested ~17 KiB frame.
build-tbeam-supreme: esp-toolchain-check
	$(ESP_ENV) cd firmware-esp32/firmware/tbeam-supreme && cargo build --release $(ESP32_CARGO_FLAGS)
	$(ESP_ENV) python3 scripts/check_xtensa_stack.py $(ESP32S3_TARGET_DIR)/firmware-tbeam-supreme --reserve 20480

flash-tbeam-supreme: espflash-check build-tbeam-supreme
	espflash flash --monitor $(ESPFLASH_PORT_ARG) $(ESPFLASH_PARTITIONS) \
		$(ESP32S3_TARGET_DIR)/firmware-tbeam-supreme

# Same single-image shape as the T-Beam: BLE, Wi-Fi coex, and PSRAM.
build-xiao-esp32s3: esp-toolchain-check
	$(ESP_ENV) cd firmware-esp32/firmware/xiao-esp32s3 && cargo build --release $(ESP32_CARGO_FLAGS)
	$(ESP_ENV) python3 scripts/check_xtensa_stack.py $(ESP32S3_TARGET_DIR)/firmware-xiao-esp32s3 --reserve 20480

# Over the factory Meshtastic image the first run fails: the reset makes it
# re-enumerate as the ROM on a new port, so run it again on that port. That
# reset also latches the S3's force-download flag, which espflash never
# clears, so the image then boots back into the ROM until the board loses
# power. Unplug it (and any battery) once after that first flash.
flash-xiao-esp32s3: espflash-check build-xiao-esp32s3
	espflash flash --monitor $(ESPFLASH_PORT_ARG) $(ESPFLASH_PARTITIONS) \
		$(ESP32S3_TARGET_DIR)/firmware-xiao-esp32s3

# The Pager's shape: the communicator, BLE, Wi-Fi coex, and PSRAM, and its
# 32 KiB reserve.
build-tdeck: esp-toolchain-check
	$(ESP_ENV) cd firmware-esp32/firmware/tdeck && cargo build --release $(ESP32_CARGO_FLAGS)
	$(ESP_ENV) python3 scripts/check_xtensa_stack.py $(ESP32S3_TARGET_DIR)/firmware-tdeck --reserve 32768 --communicator

# An image that does not answer the reset request needs download mode by
# hand: hold the trackball down while pressing reset.
flash-tdeck: espflash-check build-tdeck
	espflash flash --before usb-reset --after watchdog-reset $(ESPFLASH_PORT_ARG) $(ESPFLASH_LAYOUT_tdeck) \
		$(ESP32S3_TARGET_DIR)/firmware-tdeck

# The keyboard's own ESP32-C3 (firmware-esp32/firmware/tdeck/tkeyboard).
# The S3 cannot reach it: flashing goes through the 6-pin header beside the
# keyboard's reset button with a 3.3 V USB-UART adapter, BOOT held to
# ground at power-on. Read the stock image out with backup-tdeck-keyboard
# before flashing for the first time, and keep it; `espflash write-bin 0
# <file>` puts it back. The backup reads at 460800 baud, a quarter of the
# time; without an adapter that resets the C3, it stays at that rate, so
# enter its bootloader again before flashing.
TKEYBOARD_DIR := firmware-esp32/firmware/tdeck/tkeyboard
TKEYBOARD_ELF := firmware-esp32/target/riscv32imc-unknown-none-elf/release/firmware-tdeck-tkeyboard
TKEYBOARD_BACKUP ?= tdeck-keyboard-backup.bin
TKEYBOARD_BACKUP_BAUD ?= 460800
# CI names the version it pins.
HOST_TOOLCHAIN ?= stable
HOST_TRIPLE = $(shell rustc +$(HOST_TOOLCHAIN) -vV | sed -n 's/^host: //p')

build-tdeck-keyboard: esp-toolchain-check
	cd $(TKEYBOARD_DIR) && cargo build --release $(ESP32_CARGO_FLAGS)

flash-tdeck-keyboard: espflash-check build-tdeck-keyboard
	espflash flash --monitor --chip esp32c3 $(ESPFLASH_PORT_ARG) \
		--partition-table $(TKEYBOARD_DIR)/partitions.csv --target-app-partition ota_0 \
		--erase-parts otadata -s 4mb $(TKEYBOARD_ELF)

backup-tdeck-keyboard: espflash-check
	espflash read-flash --chip esp32c3 $(ESPFLASH_PORT_ARG) -B $(TKEYBOARD_BACKUP_BAUD) \
		0 0x400000 $(TKEYBOARD_BACKUP)

# The keyboard's logic against a model of the stock firmware, on the host.
# Stable, since the workspace's `esp` channel builds `core` for the C3 only.
# Run from here, not from inside the workspace: stable Cargo rejects the
# workspace's `.cargo/config.toml`, whose release profile uses trim-paths.
test-tdeck-keyboard:
	cargo +$(HOST_TOOLCHAIN) test --manifest-path $(TKEYBOARD_DIR)/Cargo.toml --lib --target $(HOST_TRIPLE)

# The crates Device › About › Credits lists: committed, and regenerated when
# a communicator image's dependencies change.
crate-notices: esp-toolchain-check
	$(ESP_ENV) python3 scripts/crate_notices.py

crate-notices-check: esp-toolchain-check
	$(ESP_ENV) python3 scripts/crate_notices.py --check

# The crates About UMSH › Open-source licenses lists: what `umsh-mobile-core`
# links on Android, committed as an asset so the Gradle build runs no Python,
# and regenerated when the core's dependencies change.
android-crate-notices:
	python3 scripts/crate_notices.py --android

android-crate-notices-check:
	python3 scripts/crate_notices.py --android --check

# The single-file image the web flasher writes at offset 0: second-stage
# bootloader, partition table, and application merged together.
#
# `--skip-padding` is not an optimization. Without it espflash pads the
# image out to the full flash size with 0xFF, and writing that at 0x0 runs
# straight over the `umsh` data partition—every device would lose its
# identity and saved state on update. With it the image stops after the
# application and the `umsh` partition is never touched.
#
# The shared table's `-s 4mb` is its layout, not the chip's flash size—
# every board fits 8 MiB or more and no image on it claims past 0x310000.
$(addprefix merged-bin-,$(RELEASE_BOARDS_ESP32)): merged-bin-%: espflash-check build-%
	@mkdir -p $(FW_DIR)
	espflash save-image --chip esp32s3 --merge --skip-padding $(call esp32_layout,$*) \
		$(ESP32S3_TARGET_DIR)/firmware-$* \
		$(FW_DIR)/umsh-$*-$(FW_VERSION).bin

# Every device image: the release boards plus the two that build but do not
# ship—the Heltec V2 and the T-Deck keyboard's C3. `make -k
# build-all-firmware` reports every image that fails instead of stopping at
# the first.
build-all-firmware: $(addprefix build-,$(RELEASE_BOARDS_NRF52) \
	$(RELEASE_BOARDS_ESP32) heltec-v2 tdeck-keyboard)

# ─── Firmware releases ───────────────────────────────────────────────────────
#
# The whole flow, in order:
#
#     git tag -a fw-2026.08.01        # subject, blank line, release notes
#     make release-artifacts
#     ... bench-verify the staged artifacts ...
#     git push origin main --follow-tags
#     make release-publish
#     make release-mirror   && git push origin gh-pages
#
# No target takes a version argument once HEAD is tagged. Pass
# VERSION=fw-2026.08.01 to work on a release other than the one HEAD is on.
#
# Releases are cut locally rather than in CI: this machine has the Xtensa
# toolchain the merged ESP32 image needs, and it builds xiao-nrf52, which
# CI does not. See docs/firmware-releases.md.

release-artifacts:
	$(require-release-tag)
	@git diff --quiet && git diff --cached --quiet || { \
		echo "working tree is dirty; commit or stash before cutting a release"; \
		exit 1; }
	@git rev-parse -q --verify "$(RELEASE_TAG)^{tag}" >/dev/null || { \
		echo "no annotated tag $(RELEASE_TAG). Create it first:"; \
		echo "    git tag -a $(RELEASE_TAG)"; \
		exit 1; }
	@# Checked here rather than only at publish: until the tag is pushed,
	@# re-annotating it is still harmless.
	@$(RELEASE_NOTES) | grep -q . || { \
		echo "tag $(RELEASE_TAG) has no description to use as release notes. Re-annotate it:"; \
		echo "    git tag -a -f $(RELEASE_TAG)"; \
		exit 1; }
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse "$(RELEASE_TAG)^{commit}")" || { \
		echo "HEAD is not at $(RELEASE_TAG); check out the tagged commit"; \
		exit 1; }
	rm -rf $(FW_DIR)
	@mkdir -p $(FW_DIR)
	$(MAKE) release-stage VERSION=$(VERSION) UMSH_FW_VERSION=$(RELEASE_TAG)
	scripts/release.py --version $(FW_VERSION)
	@echo
	@echo "Staged in $(FW_DIR). Verify on hardware before publishing."

# The build half, split out so the guards above run once and the version
# reaches every board's build.rs through the environment. Each dfu-zip-*
# depends on its build-*, which is also what writes the UF2 the copy below
# picks up—the release never re-converts an image, it ships the one the
# build produced.
release-stage: $(addprefix dfu-zip-,$(RELEASE_BOARDS_NRF52)) \
               $(addprefix merged-bin-,$(RELEASE_BOARDS_ESP32))
	@for board in $(RELEASE_BOARDS_NRF52); do \
		cp $(TARGET_DIR)/firmware-$$board.uf2 \
			$(FW_DIR)/umsh-$$board-$(FW_VERSION).uf2 || exit 1; \
	done
	@echo "release-stage: collected $(words $(RELEASE_BOARDS_NRF52)) UF2 images"

# Attach the staged artifacts to a GitHub Release: the archival home for
# every file, and the download URL the manifest points at. Drafted rather
# than published outright, so the asset list can be looked at before anyone
# else can see it—promote it from the web UI, or with
# `gh release edit $(RELEASE_TAG) --draft=false`. The notes are the tag's
# description, read from the local tag.
release-publish:
	@test -f $(FW_DIR)/manifest.json || { \
		echo "nothing staged for $(VERSION); run: make release-artifacts VERSION=$(VERSION)"; \
		exit 1; }
	@$(RELEASE_NOTES) | grep -q . || { \
		echo "tag $(RELEASE_TAG) has no description to use as release notes"; \
		exit 1; }
	$(RELEASE_NOTES) | gh release create $(RELEASE_TAG) --draft \
		--title "UMSH firmware $(FW_VERSION)" \
		--notes-file - \
		$(FW_DIR)/umsh-*-$(FW_VERSION).uf2 \
		$(FW_DIR)/umsh-*-$(FW_VERSION)-dfu.zip \
		$(FW_DIR)/umsh-*-$(FW_VERSION).bin \
		$(FW_DIR)/manifest.json \
		$(FW_DIR)/SHA256SUMS
	@echo
	@echo "Drafted. Review the assets, then: gh release edit $(RELEASE_TAG) --draft=false"

# Copy what the web flasher fetches into the published tree, same-origin.
#
# GitHub's release assets send no CORS headers, so a page on umsh.dev cannot
# fetch() them—hence this mirror. Only what is actually fetched goes here:
# the DFU packages and the merged ESP32 image. UF2 files are left on the
# Release, because a browser cannot write a mass-storage volume anyway and
# the download-and-drag flow works fine from a plain GitHub link.
MIRROR_KEEP ?= 3

release-mirror:
	$(require-release-tag)
	@test -f $(FW_DIR)/manifest.json || { \
		echo "nothing staged for $(VERSION); run: make release-artifacts VERSION=$(VERSION)"; \
		exit 1; }
	$(gh-pages-open)
	@# Version directories are immutable: every URL under one is meant to be
	@# cacheable forever, which only holds if the bytes never change.
	@test ! -d $(GH_PAGES_WT)/firmware/$(FW_VERSION) || { \
		echo "/firmware/$(FW_VERSION) is already published—bump the version"; \
		git worktree remove $(GH_PAGES_WT); exit 1; }
	mkdir -p $(GH_PAGES_WT)/firmware/$(FW_VERSION)
	cp $(FW_DIR)/umsh-*-$(FW_VERSION)-dfu.zip \
		$(FW_DIR)/umsh-*-$(FW_VERSION).bin \
		$(FW_DIR)/manifest.json \
		$(GH_PAGES_WT)/firmware/$(FW_VERSION)/
	scripts/release.py --index-mirror $(GH_PAGES_WT)/firmware --keep $(MIRROR_KEEP)
	$(call gh-pages-commit,firmware: mirror $(RELEASE_TAG))

# One ESP32 board published between releases, for one the current release
# does not ship:
#
#     make one-off-artifacts BOARD=heltec-v4
#     ... bench-verify the staged image, and push the commit it names ...
#     make one-off-mirror BOARD=heltec-v4
#     make gh-pages-site                    # if the live site lacks the board
#     git push origin gh-pages
#
# The build is HEAD's, named as `git describe` names it. The flasher offers
# it beside the release's boards, and the next `release-mirror` removes it.
ONE_OFF_TAG = $(shell git describe --tags --match 'fw-*')
ONE_OFF_DIR = target/firmware-release/$(patsubst fw-%,%,$(ONE_OFF_TAG))

define require-one-off-board
	@test -n "$(filter $(BOARD),$(RELEASE_BOARDS_ESP32))" || { \
		echo "BOARD must be one of: $(RELEASE_BOARDS_ESP32)"; exit 1; }
	@test -z "$$(git status --porcelain)" || { \
		echo "working tree is dirty; commit before publishing a build"; \
		exit 1; }
	@# On a tag this would clear and reuse the release's own staging directory.
	@! git describe --tags --exact-match --match 'fw-*' >/dev/null 2>&1 || { \
		echo "HEAD is a release; use release-artifacts"; exit 1; }
endef

one-off-artifacts:
	$(require-one-off-board)
	rm -rf $(ONE_OFF_DIR)
	$(MAKE) merged-bin-$(BOARD) VERSION=$(ONE_OFF_TAG) UMSH_FW_VERSION=$(ONE_OFF_TAG)
	scripts/release.py --one-off $(BOARD) \
		--version $(patsubst fw-%,%,$(ONE_OFF_TAG)) --dir $(ONE_OFF_DIR)
	@echo
	@echo "Staged in $(ONE_OFF_DIR). Verify on hardware before publishing."

one-off-mirror:
	$(require-one-off-board)
	@test -f $(ONE_OFF_DIR)/one-off.json || { \
		echo "nothing staged for HEAD; run: make one-off-artifacts BOARD=$(BOARD)"; \
		exit 1; }
	@git branch -r --contains HEAD | grep -q . || { \
		echo "push HEAD first: the published build names this commit"; exit 1; }
	$(gh-pages-open)
	scripts/release.py --one-off $(BOARD) \
		--add-one-off $(GH_PAGES_WT)/firmware --dir $(ONE_OFF_DIR) || { \
		git worktree remove $(GH_PAGES_WT); exit 1; }
	$(call gh-pages-commit,firmware: $(BOARD) $(ONE_OFF_TAG) between releases)


# ─── iOS app (apps/ios) ──────────────────────────────────────────────────────
#
# Archiving and uploading are separate targets on purpose: ExportOptions.plist
# sets `destination = upload`, so `ios-upload` hands the build to App Store
# Connect. That step should never run as a side effect of building. The usual
# release is `make ios-archive ios-upload` once the archive looks right.
#
# The build number is passed on the xcodebuild command line instead of being
# stored in the project. GENERATE_INFOPLIST_FILE synthesizes CFBundleVersion
# from CURRENT_PROJECT_VERSION, and App Store Connect rejects a build number it
# has already accepted under the same MARKETING_VERSION—so every upload needs
# a fresh one. Deriving it from the commit count keeps uploads distinct and
# traceable back to a commit with no pbxproj edit to remember or commit.
# ExportOptions.plist sets `manageAppVersionAndBuildNumber = false`, so the
# number given here is the number that lands.
#
# The count only increases while you keep landing on main; archiving from a
# shorter side branch reuses a number and App Store Connect rejects the
# duplicate. Override it for that case, or any one-off:
#
#     make ios-archive IOS_BUILD_NUMBER=$(date -u +%s)
#
# The xcframework is gitignored, so a clean checkout must build umsh-mobile-core
# before Xcode can resolve the package—hence the ios-mobile-core prerequisite.

# Xcode's Organizer (Window → Organizer → Archives) lists only what sits under
# ~/Library/Developer/Xcode/Archives/<date>/. An archive written anywhere else is
# perfectly valid and uploads fine, it just never appears in that window—so the
# archive path here is the Organizer's own directory, matching where Product →
# Archive would have put it. Organizer watches the folder and picks it up live.

IOS_PROJECT := apps/ios/UMSH.xcodeproj
IOS_EXPORT_DIR := target/ios/export
IOS_BUILD_NUMBER ?= $(shell git rev-list --count HEAD)
IOS_ARCHIVES_ROOT := $(HOME)/Library/Developer/Xcode/Archives
IOS_ARCHIVE ?= $(IOS_ARCHIVES_ROOT)/$(shell date +%Y-%m-%d)/UMSH-$(IOS_BUILD_NUMBER).xcarchive

# Uploading resolves the newest UMSH archive rather than recomputing the path
# above, which would miss when the archive and the upload land on opposite sides
# of midnight. Point it somewhere specific to upload an older build:
#
#     make ios-upload IOS_UPLOAD_ARCHIVE=~/Library/Developer/Xcode/Archives/…
# The glob is loose enough to also find archives made by Xcode's own Product →
# Archive, which names them "UMSH 8-2-26, 4.08 PM.xcarchive".
IOS_UPLOAD_ARCHIVE ?= $(shell ls -dt $(IOS_ARCHIVES_ROOT)/*/UMSH*.xcarchive 2>/dev/null | head -1)

ios-mobile-core:
	scripts/ios/build-mobile-core.sh

# Bring the string catalogs up to date with the code, with no need to open
# Xcode. Run it after changing any text in the app, and commit the catalogs
# with the change; CI fails on one that is out of date. The core is built only
# if it never was, since the strings come from the Swift sources.
ios-strings:
	@test -d packages/UMSHMobileCore/Artifacts/UMSHMobileCoreFFI.xcframework || \
		$(MAKE) ios-mobile-core
	scripts/ios/export-localizations.sh

ios-archive: ios-mobile-core
	@test -f regions/dist/world.regiondb || \
		{ echo "No regions/dist/world.regiondb—an archive must bundle the real"; \
		  echo "world database. Run: make regions-build"; exit 1; }
	xcodebuild -project $(IOS_PROJECT) -scheme UMSH \
		-destination 'generic/platform=iOS' \
		-archivePath "$(IOS_ARCHIVE)" \
		CURRENT_PROJECT_VERSION=$(IOS_BUILD_NUMBER) \
		archive

ios-upload:
	@test -n "$(IOS_UPLOAD_ARCHIVE)" || \
		{ echo "No archive found under $(IOS_ARCHIVES_ROOT)—run: make ios-archive"; exit 1; }
	@echo "Uploading $(IOS_UPLOAD_ARCHIVE)"
	xcodebuild -exportArchive -archivePath "$(IOS_UPLOAD_ARCHIVE)" \
		-exportOptionsPlist apps/ios/ExportOptions.plist \
		-exportPath $(IOS_EXPORT_DIR)

# ─── Android ──────────────────────────────────────────────────────────────────
#
# Gradle drives the Rust build: `:core` runs cargo-ndk for each ABI and
# generates the Kotlin bindings from the built library, so nothing generated
# is committed. Needs a JDK 17, the Android SDK (`ANDROID_HOME`) with the NDK
# pinned as `ndk` in apps/android/gradle/libs.versions.toml (sdkmanager
# "ndk;<version>"), cargo-ndk, and the `aarch64-linux-android` and
# `x86_64-linux-android` Rust targets.
#
# With no ANDROID_HOME or JAVA_HOME in the environment, Homebrew's locations
# are used when present.

ANDROID_HOME ?= $(wildcard /opt/homebrew/share/android-commandlinetools)
JAVA_HOME ?= $(wildcard /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home)
ifneq ($(ANDROID_HOME),)
export ANDROID_HOME
endif
ifneq ($(JAVA_HOME),)
export JAVA_HOME
endif

# Every build's version code is the commit count of HEAD, as with
# IOS_BUILD_NUMBER; Gradle reads it from git, so Android Studio's builds carry
# it too. A shorter side branch reuses a number Play has accepted, and Play
# rejects the duplicate. Override it for that case, or any one-off:
#
#     make android-sign-bundle UPLOAD_KEY_SLOT=9c ANDROID_BUILD_NUMBER=$(date -u +%s)
ANDROID_BUILD_NUMBER ?=
GRADLE := apps/android/gradlew -p apps/android $(if $(ANDROID_BUILD_NUMBER),-Pumsh.versionCode=$(ANDROID_BUILD_NUMBER))

# The `.so` for each ABI and the Kotlin bindings, without the app.
android-mobile-core:
	$(GRADLE) :core:uniffiKotlinRelease

android-debug:
	$(GRADLE) assembleDebug

android-release:
	$(GRADLE) assembleRelease

# The release app bundle for Play, unsigned. `android-sign-bundle` builds it
# and signs it with the upload key on a YubiKey (PIV, through ykcs11) into
# app-release-signed.aab; jarsigner asks for the PIV PIN. UPLOAD_KEY_SLOT is
# the key's PIV slot (9a, 9c, 9d, 9e, or 82–95), which becomes ykcs11's name
# for it; UPLOAD_KEY_ALIAS gives that name directly instead.
# `android-upload-keys` lists the names. See docs/android-releases.md.
#
# The upload key is also the app signing key, so the same target makes the
# GitHub APK: bundletool's universal APK of the same bundle, signed by
# apksigner with that key (it asks for the PIN again) into UMSH-<code>.apk.
# It and Play's builds install over each other. apksigner builds its PKCS#11
# provider by reflection, which Java 17 refuses unless the provider's package
# is exported to it.
ANDROID_BUNDLE_DIR := apps/android/app/build/outputs/bundle/release
ANDROID_VERSION_CODE = $(or $(ANDROID_BUILD_NUMBER),$(shell git rev-list --count HEAD))
ANDROID_APK = $(ANDROID_BUNDLE_DIR)/UMSH-$(ANDROID_VERSION_CODE).apk
ANDROID_BUILD_TOOLS ?= $(lastword $(sort $(wildcard $(ANDROID_HOME)/build-tools/*)))
APKSIGNER = $(if $(JAVA_HOME),PATH="$(JAVA_HOME)/bin:$$PATH") $(ANDROID_BUILD_TOOLS)/apksigner \
	-J-add-exports=jdk.crypto.cryptoki/sun.security.pkcs11=ALL-UNNAMED
APKSIGNER_PKCS11 = --provider-class sun.security.pkcs11.SunPKCS11 --provider-arg $(YKCS11_CFG) \
	--ks NONE --ks-type PKCS11 --v4-signing-enabled false
YKCS11_LIBRARY ?= $(firstword $(wildcard /opt/homebrew/lib/libykcs11.dylib /usr/local/lib/libykcs11.dylib))
PIV_SLOT_NAME_9a := PIV Authentication
PIV_SLOT_NAME_9c := Digital Signature
PIV_SLOT_NAME_9d := Key Management
PIV_SLOT_NAME_9e := Card Authentication
PIV_RETIRED_SLOTS := 82:1 83:2 84:3 85:4 86:5 87:6 88:7 89:8 8a:9 8b:10 \
	8c:11 8d:12 8e:13 8f:14 90:15 91:16 92:17 93:18 94:19 95:20
$(foreach p,$(PIV_RETIRED_SLOTS),$(eval PIV_SLOT_NAME_$(word 1,$(subst :, ,$(p))) := Retired Key $(word 2,$(subst :, ,$(p)))))
UPLOAD_KEY_SLOT ?=
UPLOAD_KEY_SLOT_NAME = $(PIV_SLOT_NAME_$(shell printf '%s' '$(UPLOAD_KEY_SLOT)' | tr A-F a-f))
UPLOAD_KEY_ALIAS ?= $(if $(UPLOAD_KEY_SLOT_NAME),X.509 Certificate for $(UPLOAD_KEY_SLOT_NAME))
YKCS11_CFG := apps/android/app/build/ykcs11.cfg
JAVA_BIN := $(if $(JAVA_HOME),$(JAVA_HOME)/bin/,)
PKCS11_KEYSTORE = -keystore NONE -storetype PKCS11 -addprovider SunPKCS11 -providerArg $(YKCS11_CFG)

android-bundle:
	$(GRADLE) :app:bundleRelease

android-ykcs11-cfg:
	@test -n "$(YKCS11_LIBRARY)" || { echo "libykcs11 not found: brew install yubico-piv-tool, or set YKCS11_LIBRARY"; exit 1; }
	@mkdir -p $(dir $(YKCS11_CFG))
	@printf 'name = yubikey\nlibrary = %s\n' "$(YKCS11_LIBRARY)" > $(YKCS11_CFG)

android-upload-keys: android-ykcs11-cfg
	$(JAVA_BIN)keytool -list $(PKCS11_KEYSTORE)

android-sign-bundle: android-ykcs11-cfg
	@command -v bundletool >/dev/null || { echo "bundletool not found: brew install bundletool"; exit 1; }
	@test -x "$(ANDROID_BUILD_TOOLS)/apksigner" || { echo "No Android build-tools under $(ANDROID_HOME)/build-tools: sdkmanager \"build-tools;36.0.0\""; exit 1; }
	@test -n "$(UPLOAD_KEY_ALIAS)" || { echo "Set UPLOAD_KEY_SLOT to the upload key's PIV slot (9a, 9c, 9d, 9e, 82–95)"; exit 1; }
	$(MAKE) android-bundle
	rm -f $(ANDROID_BUNDLE_DIR)/app-release-signed.aab
	$(JAVA_BIN)jarsigner $(PKCS11_KEYSTORE) -sigalg SHA256withRSA -digestalg SHA-256 \
		-signedjar $(ANDROID_BUNDLE_DIR)/app-release-signed.aab \
		$(ANDROID_BUNDLE_DIR)/app-release.aab "$(UPLOAD_KEY_ALIAS)"
	$(JAVA_BIN)jarsigner -verify $(ANDROID_BUNDLE_DIR)/app-release-signed.aab
	$(JAVA_BIN)keytool -printcert -jarfile $(ANDROID_BUNDLE_DIR)/app-release-signed.aab | grep -E 'Owner|SHA256'
	rm -f $(ANDROID_BUNDLE_DIR)/universal.apks $(ANDROID_BUNDLE_DIR)/universal*.apk $(ANDROID_BUNDLE_DIR)/UMSH-*.apk
	bundletool build-apks --mode=universal --bundle=$(ANDROID_BUNDLE_DIR)/app-release.aab \
		--output=$(ANDROID_BUNDLE_DIR)/universal.apks
	unzip -p $(ANDROID_BUNDLE_DIR)/universal.apks universal.apk > $(ANDROID_BUNDLE_DIR)/universal.apk
	$(ANDROID_BUILD_TOOLS)/zipalign -f -P 16 4 $(ANDROID_BUNDLE_DIR)/universal.apk $(ANDROID_BUNDLE_DIR)/universal-aligned.apk
	$(APKSIGNER) sign $(APKSIGNER_PKCS11) --ks-key-alias "$(UPLOAD_KEY_ALIAS)" \
		--out $(ANDROID_APK) $(ANDROID_BUNDLE_DIR)/universal-aligned.apk
	rm -f $(ANDROID_BUNDLE_DIR)/universal.apks $(ANDROID_BUNDLE_DIR)/universal*.apk
	$(APKSIGNER) verify --print-certs $(ANDROID_APK) | grep -E 'DN|SHA-256'
	@echo "Version code $(ANDROID_VERSION_CODE)"
	@echo "Upload $(ANDROID_BUNDLE_DIR)/app-release-signed.aab with apps/android/app/build/outputs/mapping/release/mapping.txt"
	@echo "Attach $(ANDROID_APK) to the GitHub release, with its SHA-256:"
	@shasum -a 256 $(ANDROID_APK)

# The JVM unit tests, against a host build of the core, and the custom lint
# checks' own tests.
android-test:
	$(GRADLE) testDebugUnitTest :lint-rules:test

# The emulators: umsh-api31 (Android 12's small default screen), umsh-api36
# (a Pixel 7) and umsh-tablet (a Pixel Tablet), drawn by the Mac's GPU and
# taking its keyboard.
# `android-avd` makes any that are missing and sets each up;
# `android-emulator` starts one with a window (ANDROID_AVD, umsh-api36 by
# default) and keeps its screen on.
ANDROID_AVD ?= umsh-api36

android-avd:
	scripts/android/avd.sh create

android-emulator: android-avd
	scripts/android/avd.sh start $(ANDROID_AVD)

# Installs the debug build on every connected device or emulator; set
# ANDROID_SERIAL to pick one.
android-install:
	$(GRADLE) installDebug

# The instrumented tests, on every connected device or emulator; set
# ANDROID_SERIAL to pick one. NotificationAskTest skips itself while
# POST_NOTIFICATIONS is granted, which the other classes leave it, so it runs
# again afterward with the permission revoked.
android-connected-test:
	$(GRADLE) connectedDebugAndroidTest
	$(MAKE) android-notification-ask-test

# NotificationAskTest alone, with POST_NOTIFICATIONS revoked and its user flags
# cleared first on each device (ANDROID_SERIAL, else every one attached).
# Revoking ends the app's process, so the test cannot do it itself.
ADB := $(if $(ANDROID_HOME),$(ANDROID_HOME)/platform-tools/adb,adb)
UMSH_PACKAGE := com.voria.umsh

android-notification-ask-test:
	$(GRADLE) :app:installDebug
	@for serial in $${ANDROID_SERIAL:-$$($(ADB) devices | awk 'NR > 1 && $$2 == "device" { print $$1 }')}; do \
		$(ADB) -s $$serial shell pm revoke $(UMSH_PACKAGE) android.permission.POST_NOTIFICATIONS 2>/dev/null || true; \
		$(ADB) -s $$serial shell pm clear-permission-flags $(UMSH_PACKAGE) \
			android.permission.POST_NOTIFICATIONS user-set user-fixed 2>/dev/null || true; \
	done
	$(GRADLE) :app:connectedDebugAndroidTest \
		-Pandroid.testInstrumentationRunnerArguments.class=com.voria.umsh.features.NotificationAskTest

# Screenshots (and, with A11Y=1, accessibility check results beside them)
# from the Shots classes in CLASS (comma-separated, simple names), on one
# emulator (ANDROID_SERIAL), through scripts/android/bounded-run.sh: a hard
# alarm (SHOTS_TIMEOUT seconds), logcat kept, every display setting put back
# after. SHOTS names the appearance the device is set to; LOCALE (API 33+),
# FONTSCALE, WINDOW (phone, tablet, medium, fold, landscape; without it, the
# device's own) and A11Y go to the tests' ShotRule; DENSITY is the Display
# size. The files land in SHOTS_OUT; the target fails when any test does.
#   make android-shots CLASS=GroupsShots
#   make android-shots CLASS=GroupsShots,PeersShots LOCALE=ar-XB A11Y=1
SHOTS ?= light
SHOTS_TIMEOUT ?= 1800
SHOTS_OUT ?= build/android-shots
SHOTS_ARGS = -e shots $(SHOTS) \
	$(if $(LOCALE),-e locale $(LOCALE)) \
	$(if $(FONTSCALE),-e fontScale $(FONTSCALE)) \
	$(if $(WINDOW),-e window $(WINDOW)) \
	$(if $(A11Y),-e a11y $(A11Y))

android-shots:
	@test -n "$(CLASS)" || { echo "android-shots: name the classes, CLASS=GroupsShots,..."; exit 2; }
	$(GRADLE) :app:assembleDebug :app:assembleDebugAndroidTest
	$(ADB) $(if $(ANDROID_SERIAL),-s $(ANDROID_SERIAL)) install -r -t apps/android/app/build/outputs/apk/debug/app-debug.apk
	$(ADB) $(if $(ANDROID_SERIAL),-s $(ANDROID_SERIAL)) install -r -t apps/android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
	SHOTS_OUT=$(SHOTS_OUT) DENSITY=$(DENSITY) scripts/android/bounded-run.sh $(SHOTS_TIMEOUT) shots-$(SHOTS) $(CLASS) $(SHOTS_ARGS)

# A two-node mesh on this machine for the emulator, with no radio: a
# `umsh-bridge` serving two host interfaces on the loopback. The debug app's
# Settings › Developer › Bridged radio reaches "phone" at 10.0.2.2:21838 (the
# emulator's name for this machine's loopback); `umshctl --tcp
# 127.0.0.1:21839` is the other node. The config and the bridge's identity
# live in build/android-bridge; the identity is made once and kept.
#
# The bridge also joins the default IP multicast group, so an emulator someone
# is using meets the real mesh: whatever it sends there may be carried onto
# the air by another bridge. Automated runs (tests, agents) keep off the LAN
# with an empty ANDROID_BRIDGE_LAN=.
#
# On the LAN, the bridge's tunnel server listens on every interface, so a
# bridge elsewhere can tunnel in once its identity is listed as a client;
# off it, the server stays on the loopback. ANDROID_BRIDGE_LISTEN overrides.
ANDROID_BRIDGE_DIR := build/android-bridge
ANDROID_BRIDGE_LAN ?= 1
ANDROID_BRIDGE_LISTEN ?= $(if $(ANDROID_BRIDGE_LAN),0.0.0.0:21837,127.0.0.1:21837)

android-bridge: android-bridge-config
	cd $(ANDROID_BRIDGE_DIR) && cargo run -q -p umsh-bridge -- run -c config.toml

android-bridge-config:
	cargo build -p umsh-bridge
	@mkdir -p $(ANDROID_BRIDGE_DIR)
	@test -f $(ANDROID_BRIDGE_DIR)/identity.key || \
		cargo run -q -p umsh-bridge -- keygen identity $(ANDROID_BRIDGE_DIR)/identity.key
	@printf '%s\n' \
		'[identity]' \
		'key_file = "identity.key"' \
		'[server]' \
		'listen = ["$(ANDROID_BRIDGE_LISTEN)"]' \
		'[[server.hosts]]' \
		'name = "phone"' \
		'listen = "127.0.0.1:21838"' \
		'max_frames_per_minute = 600' \
		'[[server.hosts]]' \
		'name = "peer"' \
		'listen = "127.0.0.1:21839"' \
		'max_frames_per_minute = 600' \
		'[[server.hosts]]' \
		'name = "device"' \
		'listen = "127.0.0.1:21840"' \
		'max_frames_per_minute = 600' \
		> $(ANDROID_BRIDGE_DIR)/config.toml
	@if [ -n "$(ANDROID_BRIDGE_LAN)" ]; then \
		printf '%s\n' '[server.lan]' >> $(ANDROID_BRIDGE_DIR)/config.toml; \
		echo "android-bridge: joining the LAN's IP multicast group (ANDROID_BRIDGE_LAN= keeps off it)"; \
	fi

# A companion radio's Bluetooth side for the emulator (tools/ble-test-peripheral,
# a packaged Python project run through `uv`, like tools/regiondb-build): a
# Bumble GATT peripheral on the emulator's shared virtual Bluetooth, carrying
# its frames to the "phone" host interface of the two-host bridge above, which
# runs alongside and stops with it. Run one AVD at a time against it. Commands
# on stdin inject faults (`help`). Pass the peripheral's options in
# BLE_PERIPHERAL_ARGS, for example:
#   make android-ble-peripheral BLE_PERIPHERAL_ARGS="--pairing-window"
#   make android-ble-peripheral BLE_PERIPHERAL_ARGS="--pairing-window --pairing passkey 123456"
# Its IRK and bonds persist in build/ble-test-peripheral.
BLE_PERIPHERAL := uv run --quiet --project tools/ble-test-peripheral \
	python tools/ble-test-peripheral/ble_test_peripheral.py
BLE_PERIPHERAL_ARGS ?=

android-ble-peripheral: android-bridge-config
	@command -v uv >/dev/null 2>&1 || \
		{ echo "uv not found. Install it from https://docs.astral.sh/uv/"; exit 1; }
	@cd $(ANDROID_BRIDGE_DIR) && { cargo run -q -p umsh-bridge -- run -c config.toml & \
		bridge=$$!; trap 'kill $$bridge 2>/dev/null' EXIT INT TERM; \
		cd $(CURDIR) && $(BLE_PERIPHERAL) --state build/ble-test-peripheral $(BLE_PERIPHERAL_ARGS); }

# A second device for administrative sessions beside the companion: another
# Bumble peripheral on the same netsim, with its own IRK and bonds in
# build/ble-test-device, carrying its frames to the bridge's "device" host
# interface. It starts no bridge: run it beside `make android-ble-peripheral`,
# which does. It opens in its pairing window; commands on stdin as above, and
# on 127.0.0.1:21841, where the gated `-e ble admin` instrumented test sends
# them (the emulator's 10.0.2.2). The host interface comes up with no device
# identity, which firmware never does (it makes one at first boot), so one is
# made first: a device that reports no `PROP_DEV_KEY` is never offered to Peers.
BLE_DEVICE_ARGS ?=

android-ble-device:
	@command -v uv >/dev/null 2>&1 || \
		{ echo "uv not found. Install it from https://docs.astral.sh/uv/"; exit 1; }
	cargo run -q -p umshctl -- --tcp 127.0.0.1:21840 identity generate
	$(BLE_PERIPHERAL) --state build/ble-test-device --transport android-netsim:name=umsh-device \
		--bridge 127.0.0.1:21840 --control 127.0.0.1:21841 --name "Heltec 9C1E" --model-id 7 \
		--pairing-window $(BLE_DEVICE_ARGS)

# The peripheral's codecs against the committed vectors, and its lint.
ble-test-peripheral-check:
	cd tools/ble-test-peripheral && uv run --quiet ruff format --check .
	cd tools/ble-test-peripheral && uv run --quiet ruff check .
	cd tools/ble-test-peripheral && uv run --quiet pytest -q

# Regenerates the golden vectors from this workspace's Rust codecs. Commit the
# result; `cargo test -p umsh-mobile-core --test ble_test_vectors` fails while
# the committed file differs.
ble-test-vectors:
	cargo run -q -p umsh-mobile-core --example ble_test_vectors \
		> tools/ble-test-peripheral/tests/vectors.json.tmp
	mv tools/ble-test-peripheral/tests/vectors.json.tmp tools/ble-test-peripheral/tests/vectors.json

# Where `cargo install` puts a binary, by cargo's own precedence.
CARGO_BIN_DIR := $(or $(CARGO_INSTALL_ROOT),$(CARGO_HOME),$(HOME)/.cargo)/bin

# The completion scripts are generated by the binary just installed, so
# they never describe a different version's commands.
install-umshctl:
	cargo install --path tools/umshctl
	@python3 scripts/install_completions.py "$(CARGO_BIN_DIR)/umshctl"

install-umsh-bridge:
	cargo install --path tools/umsh-bridge

# ─── Communicator simulator ──────────────────────────────────────────────────
#
# A communicator on the host (firmware/host-communicator): the T-Deck's or
# the T-LoRa Pager's interface in a window, over the Pager's own session and
# device node, with the UMSH-over-IP-Multicast group as its radio. Needs SDL2
# (`brew install sdl2`). Built with the `simulator` profile: optimized enough
# that layout and painting keep up with the input, and quick to rebuild. See
# firmware/host-communicator/README.md.
#
# NAME picks the instance (each is its own device, kept under
# ~/.config/umsh-host-communicator/NAME); SIMULATOR_ARGS passes anything else:
#   make run-simulator-communicator NAME=alice
#   make run-simulator-communicator NAME=bob SIMULATOR_ARGS="--board pager"
#   make run-simulator-communicator-demo
#   make simulator-communicator-tours    # the walkthroughs, on both boards
#
# The tours in tours/ run on both boards, those in tours/tdeck/ on the T-Deck
# alone, and those in tours/long/ on both boards with the Public group's
# long history, each into $(TOURS_OUT)/BOARD/TOUR/. Those in tours/tiles/ (both
# boards) and tours/tdeck/tiles/ (the T-Deck) read map tiles from the synthetic
# card in $(TOURS_CARD), which scripts/map_tile_card.py writes. To see what a change did to
# them, keep a run from before it and compare (changed pixels per shot):
#   make simulator-communicator-tours TOURS_OUT=target/tours-before
#   make simulator-communicator-tours compare-simulator-communicator-tours
#
# SIMULATOR_FEATURES builds it with features of its own.

SIMULATOR_FEATURES ?=
SIMULATOR_CARGO_FEATURES := $(if $(SIMULATOR_FEATURES),--features $(SIMULATOR_FEATURES))
TOURS_OUT ?= target/tours
TOURS_BASELINE ?= target/tours-before
TOURS_DIR := firmware/host-communicator/tours
TOURS_CARD := firmware/host-communicator/card

build-simulator-communicator:
	cargo build --profile simulator -p firmware-host-communicator $(SIMULATOR_CARGO_FEATURES)

run-simulator-communicator:
	cargo run --profile simulator -p firmware-host-communicator $(SIMULATOR_CARGO_FEATURES) -- $(NAME) $(SIMULATOR_ARGS)

run-simulator-communicator-demo:
	cargo run --profile simulator -p firmware-host-communicator $(SIMULATOR_CARGO_FEATURES) -- --demo $(SIMULATOR_ARGS)

simulator-communicator-tours: build-simulator-communicator
	@for board in pager tdeck; do \
		tours="$(TOURS_DIR)/*.txt $(TOURS_DIR)/tiles/*.txt"; \
		if [ $$board = tdeck ]; then tours="$$tours $(TOURS_DIR)/tdeck/*.txt $(TOURS_DIR)/tdeck/tiles/*.txt"; fi; \
		tours="$$tours $(TOURS_DIR)/long/*.txt"; \
		for tour in $$tours; do \
			name=$$(basename $$tour .txt); \
			extra=""; \
			case $$tour in \
				*/long/*) extra=--long-history;; \
				*/tiles/*) extra="--tiles $(TOURS_CARD)";; \
			esac; \
			echo "tour $$board $$name"; \
			target/simulator/host-communicator --demo $$extra --board $$board $(SIMULATOR_ARGS) --script $$tour --out $(TOURS_OUT)/$$board/$$name > /dev/null || exit 1; \
		done; \
	done

compare-simulator-communicator-tours:
	python3 scripts/compare_tours.py $(TOURS_BASELINE) $(TOURS_OUT)

# ─── Wireshark ───────────────────────────────────────────────────────────────
#
# Both targets symlink rather than copy, so "install" also covers
# "update" and the installed tree can never drift from this checkout.
#
# The two directories are NOT siblings, and the difference is not
# guessable: Wireshark's Lua loader still reads the legacy personal
# config dir, but extcap only ever looks in the XDG one, so an extcap
# placed next to the dissector silently never appears. Ask Wireshark
# where it actually looks instead of hardcoding a guess.

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
	WIRESHARK_PLUGIN_DIR := $(HOME)/.config/wireshark/plugins
else
	WIRESHARK_PLUGIN_DIR := $(HOME)/.local/lib/wireshark/plugins
endif

TSHARK ?= $(shell command -v tshark 2>/dev/null || echo /Applications/Wireshark.app/Contents/MacOS/tshark)
WIRESHARK_EXTCAP_DIR := $(shell $(TSHARK) -G folders 2>/dev/null \
	| awk -F'\t' '/^Personal Extcap path:/ {print $$NF}')
ifeq ($(WIRESHARK_EXTCAP_DIR),)
	WIRESHARK_EXTCAP_DIR := $(HOME)/.local/lib/wireshark/extcap
endif

# `-n` matters on a re-run: without it `ln -s` follows the symlink left by
# the previous install and plants a second one *inside* the dissector
# directory, pointing at its own parent.
install-dissector:
	mkdir -p $(WIRESHARK_PLUGIN_DIR)
	ln -sfn "$(CURDIR)/dissectors/umsh" $(WIRESHARK_PLUGIN_DIR)/umsh

# Coloring rules cannot come from the dissector—a Lua dissector has no way
# to colour a packet-list row—so the rule that inverts protocol violations
# has to be installed into Wireshark's own rule set.
#
# The rule goes at the TOP: rules are first-match-wins, and the stock set ends
# with broad transport rules (UDP, TCP) that would otherwise claim a UMSH frame
# carried over the capture encapsulation before this one is reached.
#
# Seeding from the global file first matters. A personal colorfilters file
# replaces the defaults rather than extending them, so writing one that holds
# only this rule would silently discard every stock rule the user has.
WIRESHARK_COLORFILTERS := $(HOME)/.config/wireshark/colorfilters
WIRESHARK_STOCK_COLORFILTERS := $(shell $(TSHARK) -G folders 2>/dev/null \
	| awk -F'\t' '/^Global configuration:/ {print $$NF"/colorfilters"}')

install-colorfilters:
	@mkdir -p $(dir $(WIRESHARK_COLORFILTERS))
	@if [ ! -f "$(WIRESHARK_COLORFILTERS)" ] && [ -f "$(WIRESHARK_STOCK_COLORFILTERS)" ]; then \
		cp "$(WIRESHARK_STOCK_COLORFILTERS)" "$(WIRESHARK_COLORFILTERS)"; \
		echo "seeded $(WIRESHARK_COLORFILTERS) from the stock rules"; \
	fi
	@if grep -q 'umsh\.violation' "$(WIRESHARK_COLORFILTERS)" 2>/dev/null; then \
		echo "UMSH coloring rule already installed"; \
	else \
		cat "$(CURDIR)/dissectors/umsh/umsh-colorfilters" "$(WIRESHARK_COLORFILTERS)" \
			2>/dev/null > "$(WIRESHARK_COLORFILTERS).tmp"; \
		mv "$(WIRESHARK_COLORFILTERS).tmp" "$(WIRESHARK_COLORFILTERS)"; \
		echo "UMSH coloring rule added to $(WIRESHARK_COLORFILTERS)"; \
		echo "(restart Wireshark, or View -> Coloring Rules -> OK, to pick it up)"; \
	fi

# The dissector is a prerequisite, not a convenience: a live capture
# arriving with no dissector installed renders as undissected bytes.
# The filename here becomes the preference key prefix Wireshark saves
# the capture options under, so it must not be renamed later.
install-extcap: install-umshctl install-dissector
	mkdir -p $(WIRESHARK_EXTCAP_DIR)
	ln -sfn "$(CARGO_BIN_DIR)/umshctl" $(WIRESHARK_EXTCAP_DIR)/umshctl

# ─── Docs ────────────────────────────────────────────────────────────────────

web-debugger:
	wasm-pack build tools/ulcp-web-debugger/engine --target web \
		--out-dir ../www/pkg --out-name umsh_ulcp_web_engine


# Every workspace crate is documented and published. `--no-deps` means
# target/doc holds exactly our crates plus rustdoc's shared assets, so
# gh-pages copies the tree wholesale rather than naming crates—a list
# would silently omit each new crate.
#
# A crate that only compiles for the embedded target still has to *document*
# on the host. Gate such items on `target_os = "none"` with a host fallback
# rather than on a feature alone; `#[cfg(doc)]` does not help, because it
# applies to the crate being documented and not to its dependencies.
docs:
	mdbook build docs/protocol-legacy/
	mdbook build docs/protocol/

rust-docs:
	rm -rf target/doc
	cargo doc --workspace --all-features --no-deps

rust-docs-nightly:
	rm -rf target/doc
	cargo +nightly doc --workspace --all-features --no-deps -Zrustdoc-map

docs-serve:
	mdbook serve docs/protocol/

docs-legacy-serve:
	mdbook serve docs/protocol-legacy/

# ─── Arduino library ─────────────────────────────────────────────────────────
#
# The library's desktop tests, built with the system C++ compiler against a
# stub of the Arduino core: the vector file it shares with the Rust codecs,
# and its link against a stub radio. The Rust side of the vectors is
# `cargo test -p umsh-ulcp -p umsh-text --test arduino_vectors`.

ARDUINO_TEST_BIN := target/arduino-test/umsh_test

arduino-test:
	mkdir -p $(dir $(ARDUINO_TEST_BIN))
	$(CXX) -std=c++11 -Wall -Wextra -Wshadow -Werror \
		-Ipackages/umsh-arduino/test -Ipackages/umsh-arduino/src \
		packages/umsh-arduino/src/*.cpp packages/umsh-arduino/test/umsh_test.cpp \
		-o $(ARDUINO_TEST_BIN)
	$(ARDUINO_TEST_BIN) packages/umsh-arduino/test/vectors.txt

# ─── Region database ─────────────────────────────────────────────────────────
#
# The compiler is a packaged Python project under tools/regiondb-build, managed
# with uv. It is the repository's only Python with third-party dependencies:
# scripts/ stays stdlib-only because building firmware must need nothing but a
# Rust toolchain, and none of this is on that path.
#
# Only regions-fetch touches the network, and only regions-update reads
# regions/vendor/. Everything else runs on the committed tree.

# Run from the repository root through uv's project flag, so every path on a
# command line is relative to where the developer actually is.
REGIONDB_BUILD := uv run --quiet --project tools/regiondb-build regiondb-build
REGIONS_ROOT ?= regions
REGIONS_FIXTURE := $(REGIONS_ROOT)/tests/fixture
# ISO year, ISO week, then the build within that week. %G rather than %Y
# because %V is an ISO week number and the two disagree in the days either
# side of New Year.
DATASET_VERSION ?= $(shell date -u +%G.%V).1

regions-fetch:
	@command -v uv >/dev/null 2>&1 || 		{ echo "uv not found. Install it from https://docs.astral.sh/uv/"; exit 1; }
	$(REGIONDB_BUILD) --root $(REGIONS_ROOT) fetch

regions-update:
	$(REGIONDB_BUILD) --root $(REGIONS_ROOT) update

# Re-derives every extract from the pinned vendor files and fails if what is
# committed differs, so an extract cannot drift from its source or be edited by
# hand without the check noticing. Needs regions-fetch first.
regions-update-check:
	$(REGIONDB_BUILD) --root $(REGIONS_ROOT) update --check

# The global build. Needs the country boundary layer from regions-update, which
# is too large to commit; see regions/README.md.
regions-build:
	$(REGIONDB_BUILD) --root $(REGIONS_ROOT) build \
		--dataset-version $(DATASET_VERSION) \
		--output $(REGIONS_ROOT)/dist/world.regiondb

# The fixture database is a committed build output. Regenerate it whenever the
# fixture source tree or the compiled format changes; the test suites compare
# against it and never build one themselves.
regions-build-fixture:
	$(REGIONDB_BUILD) --root $(REGIONS_FIXTURE) build \
		--dataset-version fixture-1 \
		--output $(REGIONS_FIXTURE)/fixture.regiondb \
		--report $(REGIONS_FIXTURE)/build-report.json
	cp $(REGIONS_FIXTURE)/fixture.regiondb \
		packages/UMSHMobileCore/Tests/UMSHMobileCoreTests/Resources/fixture.regiondb

# Offline. Checks the committed fixture against its known points and proves the
# lookup cache agrees with an exhaustive scan of the same geometry.
regions-check:
	$(REGIONDB_BUILD) --root $(REGIONS_ROOT) validate \
		--db $(REGIONS_FIXTURE)/fixture.regiondb \
		--points $(REGIONS_ROOT)/tests/known-points.yaml \
		--sample 5000

regions-test: regions-check
	cd tools/regiondb-build && uv run --quiet ruff format --check .
	cd tools/regiondb-build && uv run --quiet ruff check .
	cd tools/regiondb-build && uv run --quiet pytest -q
	cargo test --locked -p umsh-regiondb

# Regenerates the map's Natural Earth basemap from the pinned downloads.
# Committed output: the viewer is a static app with no build step, and the
# basemap is not a database input.
regions-map:
	$(REGIONDB_BUILD) --root $(REGIONS_ROOT) basemap \
		--output site/static/regions/map/basemap

# Put a built world database where Zola will publish it. /regions is served
# straight out of site/static, so the map finds the database at the relative
# path it already asks for and nothing else changes. The copy is a build
# artifact living in an otherwise all-source directory; .gitignore keeps it
# from being committed by accident.
regions-stage:
	@test -f $(REGIONS_ROOT)/dist/world.regiondb || \
		{ echo "No world database yet. Build one with: make regions-build"; exit 1; }
	@mkdir -p site/static/regions
	cp $(REGIONS_ROOT)/dist/world.regiondb site/static/regions/world.regiondb
	@echo "Staged $$(du -h site/static/regions/world.regiondb | cut -f1) into site/static/regions/."

# Serve the map locally against whichever database is around: the staged world
# build when there is one, the committed fixture otherwise. The fixture is Bay
# Area only, with placeholder rectangles for US and CA.
regions-map-serve:
	@if [ -f $(REGIONS_ROOT)/dist/world.regiondb ]; then \
		$(MAKE) --no-print-directory regions-stage; \
	else \
		mkdir -p site/static/regions; \
		cp $(REGIONS_FIXTURE)/fixture.regiondb site/static/regions/world.regiondb; \
		echo "No world build—serving the Bay Area fixture. Build the real one with: make regions-build"; \
	fi
	$(MAKE) --no-print-directory site-serve

# Publish the site with the region database in it. Two passes rather than a
# prerequisite list, because the database has to be staged before Zola reads
# site/static and make is free to order prerequisites however it likes.
#
# Each published database is a new ~5 MB blob on the gh-pages branch. That is
# the cost of letting a browser open the map with no upload, and it is worth
# watching if this becomes a habit rather than a look-at-this.
gh-pages-with-regions:
	$(MAKE) regions-stage
	$(MAKE) gh-pages

regions-diff:
	@test -n "$(OLD)" || { echo "usage: make regions-diff OLD=old-build-report.json"; exit 1; }
	$(REGIONDB_BUILD) diff $(OLD) $(REGIONS_ROOT)/dist/build-report.json

# ─── Website (umsh.dev) ──────────────────────────────────────────────────────
#
# Sources live in site/. Zola 0.23 or newer is required—it moved to Tera v2,
# and the templates use its syntax.

ZOLA ?= zola
GH_PAGES_WT := /tmp/umsh-gh-pages

site:
	@command -v $(ZOLA) >/dev/null 2>&1 || \
		{ echo "zola not found. Install it with: brew install zola"; exit 1; }
	$(ZOLA) --root site build

# Fast loop for templates and styles. Note that /docs/* 404s here—those
# trees are layered in only when the whole site is assembled.
site-serve:
	$(ZOLA) --root site serve

site-check:
	$(ZOLA) --root site check

# The flasher's serial-DFU framing, checked against golden frames generated
# from an independent transcription of the protocol. No board required.
site-test:
	node --test "site/tests/flasher/*.test.mjs"
	node --test "site/tests/regions/*.test.mjs"

# Drives the region map in a real browser: boots the page, opens a database,
# runs a lookup, and fails on any console error. Separate from site-test
# because it needs Chromium and a Playwright install, which CI does not carry;
# the conformance tests above cover the lookup logic without a browser.
regions-map-check:
	uv run --project tools/regiondb-build python tools/regiondb-build/smoke_map.py

# The published tree as it will actually look, including the books. Serve it
# with: python3 -m http.server 8000 -d target/site-preview
#
# Built against a localhost base URL rather than umsh.dev, so the preview loads
# its own stylesheet and scripts instead of the deployed ones. The flasher
# depends on this: its Content-Security-Policy is `script-src 'self'`, so a
# module served from another origin would simply be blocked. Override the port
# with SITE_PREVIEW_URL if 8000 is taken.
SITE_PREVIEW_URL ?= http://localhost:8000

site-preview: docs rust-docs-nightly
	@command -v $(ZOLA) >/dev/null 2>&1 || \
		{ echo "zola not found. Install it with: brew install zola"; exit 1; }
	$(ZOLA) --root site build --base-url $(SITE_PREVIEW_URL)
	rm -rf target/site-preview
	mkdir -p target/site-preview/docs/protocol target/site-preview/docs/ueps \
		target/site-preview/docs/rust
	cp -R site/public/. target/site-preview/
	cp -R docs/protocol-legacy/book/. target/site-preview/docs/protocol/
	cp -R docs/protocol/book/. target/site-preview/docs/ueps/
	cp -R target/doc/. target/site-preview/docs/rust/
	cp docs/rust-index.html target/site-preview/docs/rust/index.html
	@# Layer in whatever release has been staged locally, in the same shape
	@# `release-mirror` publishes, so the flasher's "latest release" mode has
	@# something same-origin to fetch.
	@for dir in target/firmware-release/*/; do \
		test -f "$$dir/manifest.json" || continue; \
		version=$$(basename "$$dir"); \
		mkdir -p target/site-preview/firmware/$$version; \
		cp "$$dir"/manifest.json target/site-preview/firmware/$$version/; \
		cp "$$dir"/umsh-*-dfu.zip "$$dir"/umsh-*.bin \
			target/site-preview/firmware/$$version/ 2>/dev/null || true; \
	done
	@test ! -d target/site-preview/firmware || \
		scripts/release.py --index-mirror target/site-preview/firmware --keep $(MIRROR_KEEP)
	@echo "Preview assembled. Serve it with:"
	@echo "    python3 -m http.server 8000 -d target/site-preview"

# Who owns what in the published tree:
#
#   /              the Zola site—wiped and replaced on every run
#   /docs/protocol the legacy mdBook spec (docs/protocol-legacy)—wiped and replaced on every run
#   /docs/ueps     the UEP mdBook (docs/protocol)—wiped and replaced on every run
#   /docs/rust     rustdoc—wiped and replaced by `gh-pages`, left alone by
#                  `gh-pages-site`
#   /firmware      release artifacts, written by `release-mirror`
#   /tools         reserved for the ULCP web debugger
#
# Anything landing at the published root outside Zola's control has to be
# added to the preserve list in `gh-pages`, or the next deploy deletes it.

# Check out the published branch and sync it with origin. Shared by
# `gh-pages` and `release-mirror`, which write disjoint parts of the same
# tree and must not each grow their own copy of this.
define gh-pages-open
	@if ! git show-ref --quiet refs/heads/gh-pages; then \
		echo "Creating gh-pages branch..."; \
		git worktree add $(GH_PAGES_WT) --orphan -b gh-pages; \
	else \
		echo "Updating gh-pages branch..."; \
		git fetch origin gh-pages || echo "warning: could not reach origin, using the local branch"; \
		git worktree add $(GH_PAGES_WT) gh-pages 2>/dev/null || true; \
	fi
	@# Fast-forward onto origin first. This is a no-op when the local branch
	@# is ahead and fails loudly if the two have diverged, rather than
	@# quietly discarding whatever was published from somewhere else.
	@if git show-ref --quiet refs/remotes/origin/gh-pages; then \
		git -C $(GH_PAGES_WT) merge --ff-only origin/gh-pages || \
			{ echo "gh-pages has diverged from origin. Reconcile it by hand."; exit 1; }; \
	fi
endef

# Commit the worktree and close it. $(1) is the commit message. Neither
# caller pushes: what reaches the internet stays a deliberate act.
define gh-pages-commit
	@# Pushing a tree with no CNAME makes GitHub drop the custom domain.
	@test -s $(GH_PAGES_WT)/CNAME || \
		{ echo "CNAME missing from the published tree—refusing to publish."; exit 1; }
	cd $(GH_PAGES_WT) && \
		git add -A && \
		git diff --cached --quiet || git commit -m "$(1)"
	git worktree remove $(GH_PAGES_WT)
	@echo "gh-pages branch updated. Push with: git push origin gh-pages"
endef

# /regions is deliberately absent from the preserve list below: the region
# map arrives through site/static/, so Zola owns it and rewriting it every
# deploy is correct. The published database goes the same way—regions-stage
# copies it into site/static/regions/ before Zola runs—which is what keeps
# this list short. Writing a .regiondb into the published tree from outside
# Zola, the way release-mirror writes /firmware, would instead need /regions
# preserved here, or the next `make gh-pages` would delete the database out
# from under the map.
#
# Everything except /docs/rust, shared by both deploys so the preserve list
# above exists in exactly one place.
define gh-pages-lay
	find $(GH_PAGES_WT) -mindepth 1 -maxdepth 1 \
		! -name .git ! -name docs ! -name firmware ! -name tools \
		-exec rm -rf {} +
	rm -rf $(GH_PAGES_WT)/docs/protocol $(GH_PAGES_WT)/docs/ueps
	cp -R site/public/. $(GH_PAGES_WT)/
	mkdir -p $(GH_PAGES_WT)/docs/protocol $(GH_PAGES_WT)/docs/ueps
	cp -R docs/protocol-legacy/book/. $(GH_PAGES_WT)/docs/protocol/
	cp -R docs/protocol/book/. $(GH_PAGES_WT)/docs/ueps/
	touch $(GH_PAGES_WT)/.nojekyll
endef

gh-pages: site docs rust-docs-nightly
	$(gh-pages-open)
	$(gh-pages-lay)
	rm -rf $(GH_PAGES_WT)/docs/rust
	mkdir -p $(GH_PAGES_WT)/docs/rust
	cp -R target/doc/. $(GH_PAGES_WT)/docs/rust/
	cp docs/rust-index.html $(GH_PAGES_WT)/docs/rust/index.html
	$(call gh-pages-commit,Update GitHub Pages)

# The site and the spec without the rustdoc rebuild, which is the slow half of
# a deploy: `rust-docs-nightly` wipes target/doc first, so it never gets to be
# incremental. /docs/rust is left exactly as published—not deleted, and not
# round-tripped through a possibly stale local target/doc. Use `gh-pages` when
# the API docs themselves need to move.
gh-pages-site: site docs
	$(gh-pages-open)
	$(gh-pages-lay)
	$(call gh-pages-commit,Update GitHub Pages: site and spec)


clean-workspaces:
	for DIR in .claude/worktrees/* ; do ( cd $$DIR ; cargo clean && rm -fr target fuzz/target packages/UMSHMobileCore/Artifacts/UMSHMobileCoreFFI.xcframework docs/protocol/book docs/protocol-legacy/book && cd firmware-esp32 && rm -fr target && cargo clean )  ; done

# --- Fuzzing ------------------------------------------------------------
# Targets live in crates/umsh-fuzz-harness; fuzz/ is thin libFuzzer wrappers
# in a workspace of its own, which is why these change directory: its
# rust-toolchain.toml pins the nightly cargo-fuzz needs. `cargo test` replays
# the committed seeds and regressions without any of this.
#
#   make fuzz TARGET=text_engine FUZZ_SECONDS=600
#   make fuzz-min TARGET=text_engine INPUT=artifacts/text_engine/crash-...

FUZZ_SANITIZER ?= none
FUZZ_SECONDS ?= 60
FUZZ_MAX_LEN ?= 4096
# Seconds one input may run before libFuzzer records it as a hang.
FUZZ_TIMEOUT ?= 25
FUZZ_SEEDS = ../crates/umsh-fuzz-harness/seeds
# A dependency declaring cdylib is linked with the instrumentation's symbols
# unresolved, which macOS's linker refuses unless told the fuzz binary will
# supply them.
ifeq ($(shell uname -s),Darwin)
FUZZ_ENV = RUSTFLAGS="-Clink-arg=-Wl,-undefined,dynamic_lookup"
endif

fuzz-check:
	@command -v cargo-fuzz >/dev/null || { echo "cargo install cargo-fuzz --locked" >&2; exit 1; }
	@test -n "$(TARGET)" || { echo "TARGET= is required; 'cd fuzz && cargo fuzz list' lists them" >&2; exit 1; }

fuzz-build:
	cd fuzz && $(FUZZ_ENV) cargo fuzz build -s $(FUZZ_SANITIZER)

fuzz: fuzz-check
	mkdir -p fuzz/corpus/$(TARGET) crates/umsh-fuzz-harness/seeds/$(TARGET)
	cd fuzz && $(FUZZ_ENV) cargo fuzz run -s $(FUZZ_SANITIZER) $(TARGET) corpus/$(TARGET) $(FUZZ_SEEDS)/$(TARGET) \
		-- -max_total_time=$(FUZZ_SECONDS) -max_len=$(FUZZ_MAX_LEN) -timeout=$(FUZZ_TIMEOUT)

# Every target briefly. Stops at the first crash.
fuzz-smoke:
	for target in $$(cd fuzz && cargo fuzz list); do \
		$(MAKE) fuzz TARGET=$$target || exit 1; \
	done

fuzz-seeds:
	cargo run -p umsh-fuzz-harness --example gen_seeds

# Shrink a crash, ready to commit under regressions/<target>/.
fuzz-min: fuzz-check
	cd fuzz && $(FUZZ_ENV) cargo fuzz tmin -s $(FUZZ_SANITIZER) $(TARGET) $(INPUT)

fuzz-coverage: fuzz-check
	cd fuzz && $(FUZZ_ENV) cargo fuzz coverage $(TARGET) corpus/$(TARGET) $(FUZZ_SEEDS)/$(TARGET)
