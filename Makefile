.PHONY: upgrade unused_dependencies format clean test ios android ebpf_setup windows_benchmark windows_benchmark_no_etw macos_benchmark macos_benchmark_no_es linux_benchmark linux_benchmark_no_ebpf macos_fim_benchmark macos_fim_benchmark_no_es macos_es_test caller_lookup_test

upgrade:
	rustup update
	cargo install -f cargo-upgrades
	cargo upgrades
	cargo update

unused_dependencies:
	cargo +nightly udeps

format:
	cargo fmt
	cd ebpf && cargo fmt

clean:
	cargo clean
	rm -rf ./build/
	rm -rf ./target/

check:
	cargo hack check --all-features --all-targets
	cargo hack check --all-features --all-targets --target=aarch64-apple-ios
	cargo hack check --all-features --all-targets --target=aarch64-unknown-linux-gnu

ios:
	cargo build --target=aarch64-apple-ios

android:
	cross build --release --target x86_64-linux-android


windows_test:
	cargo test --features packetcapture,asyncpacketcapture,etw,fim -- --nocapture --test-threads=1

# Who calls a local server, in a build without packet capture (every platform).
caller_lookup_test:
	cargo test --no-default-features --features caller-lookup --lib local_peer -- --test-threads=1

windows_test_no_etw:
	cargo test --features packetcapture,asyncpacketcapture,fim -- --nocapture --test-threads=1

# L7 Attribution Benchmark targets
windows_benchmark:
	cargo test --features packetcapture,asyncpacketcapture,etw --test l7_benchmark_test -- --nocapture

windows_benchmark_no_etw:
	cargo test --features packetcapture,asyncpacketcapture --test l7_benchmark_test -- --nocapture

# Codesign test binaries with the ES entitlement for Endpoint Security testing.
#
# ES entitlement enforcement on macOS with SIP enabled:
#   - Requires Developer ID Application + notarization
#   - Ad-hoc works in CI runners (relaxed security)
#   - macos_es_test: full local flow (sign + notarize + run)
#   - macos_codesign_es: ad-hoc for CI use only
ES_ENTITLEMENTS := /tmp/flodbadd_es_test.entitlements
CODESIGN_IDENTITY ?= -
macos_codesign_es:
	@sudo chown -R $$(id -un) "$$HOME/.cargo" ./target 2>/dev/null || true
	cargo test --features packetcapture,asyncpacketcapture,endpointsecurity,fim --no-run 2>&1
	@printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n\t<key>com.apple.developer.endpoint-security.client</key>\n\t<true/>\n</dict>\n</plist>\n' > $(ES_ENTITLEMENTS)
	@if [ "$(CODESIGN_IDENTITY)" = "-" ]; then \
		echo "No Developer ID cert found -- signing ad-hoc (ES will only work in CI or with SIP disabled)"; \
	else \
		echo "Signing with: $(CODESIGN_IDENTITY)"; \
	fi
	@for binary in target/debug/deps/*-*; do \
		if [ -x "$$binary" ] && [ ! -d "$$binary" ] && case "$$binary" in *.d|*.o|*.rmeta) false;; *) true;; esac; then \
			codesign --force --sign "$(CODESIGN_IDENTITY)" --entitlements $(ES_ENTITLEMENTS) "$$binary" 2>/dev/null && \
			echo "Signed: $$binary"; \
		fi; \
	done

HELPER_FIND_PROFILE := ../edamame_helper/macos/find-provisioning-profile.sh
HELPER_PROV_PROFILE = $(shell $(HELPER_FIND_PROFILE) com.edamametechnologies.edamame-helper 2>/dev/null)

macos_es_test:
	$(eval ES_BIN := $(shell cargo test --features packetcapture,asyncpacketcapture,endpointsecurity,fim --no-run 2>&1 | grep 'unittests src/lib.rs' | sed 's/.*(\(.*\))/\1/'))
	@echo "Test binary: $(ES_BIN)"
	@if [ -z "$(HELPER_PROV_PROFILE)" ]; then \
		echo "No ES provisioning profile found. Run: cd ../edamame_helper && fastlane dev"; \
		exit 1; \
	fi
	@printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n\t<key>com.apple.developer.endpoint-security.client</key>\n\t<true/>\n</dict>\n</plist>\n' > $(ES_ENTITLEMENTS)
	codesign --force --timestamp --options=runtime \
		--entitlements $(ES_ENTITLEMENTS) \
		-i com.edamametechnologies.edamame-helper \
		--sign "Developer ID Application: Edamame Technologies (WSL782B48J)" "$(ES_BIN)"
	sudo "$(ES_BIN)" l7_es::tests::test_es_entitlement_active --nocapture

macos_benchmark: macos_codesign_es
	$(eval BENCH_BIN := $(shell find target/debug/deps -name 'l7_benchmark_test-*' -perm +111 ! -name '*.d' ! -name '*.o' | head -1))
	sudo -E "$(BENCH_BIN)" --nocapture

macos_benchmark_no_es:
	sudo -E env $(ROOT_CARGO_ENV) cargo test --features packetcapture,asyncpacketcapture --test l7_benchmark_test -- --nocapture

linux_benchmark: ebpf_setup
	$(shell which sudo) -E env $(ROOT_CARGO_ENV) $(shell which cargo) test --features packetcapture,asyncpacketcapture,ebpf --test l7_benchmark_test -- --nocapture

linux_benchmark_no_ebpf:
	$(shell which sudo) -E env $(ROOT_CARGO_ENV) $(shell which cargo) test --features packetcapture,asyncpacketcapture --test l7_benchmark_test -- --nocapture

# FIM Attribution Benchmark targets
macos_fim_benchmark: macos_codesign_es
	$(eval BENCH_BIN := $(shell find target/debug/deps -name 'fim_attribution_benchmark_test-*' -perm +111 ! -name '*.d' ! -name '*.o' | head -1))
	sudo -E "$(BENCH_BIN)" --nocapture

macos_fim_benchmark_no_es:
	sudo -E env $(ROOT_CARGO_ENV) cargo test --features fim --test fim_attribution_benchmark_test -- --nocapture

# Setup the environment for eBPF testing
ebpf_setup:
	@echo "Setting up eBPF environment..."
	-sudo mount -t debugfs none /sys/kernel/debug 2>/dev/null || true
	-sudo mount -t bpf none /sys/fs/bpf 2>/dev/null || true
	-sudo sysctl -w kernel.perf_event_paranoid=-1 || true
	-sudo sysctl -w kernel.unprivileged_bpf_disabled=0 || true
	-sudo sysctl -w net.core.bpf_jit_enable=1 || true

# What the root cargo needs to find the caller's toolchain. `sudo -E` alone
# is not enough on the ubuntu-26.04 image: rustup under root saw no
# RUSTUP_TOOLCHAIN and the image has no default toolchain, so cargo had no
# version to run (2026-11-03). The toolchain is the caller's active one.
ROOT_CARGO_ENV = HOME=$(HOME) RUSTUP_HOME=$(or $(RUSTUP_HOME),$(HOME)/.rustup) CARGO_HOME=$(or $(CARGO_HOME),$(HOME)/.cargo) RUSTUP_TOOLCHAIN=$(or $(RUSTUP_TOOLCHAIN),$(shell rustup show active-toolchain 2>/dev/null | cut -d' ' -f1))

linux_test: ebpf_setup
	@echo "Running all tests with eBPF support..."
	@echo "Current kernel: $$(uname -r)"
	@echo "Debug filesystem: $$(mount | grep debugfs || echo 'Not mounted')"
	@echo "BPF filesystem: $$(mount | grep bpf || echo 'Not mounted')"
	$(shell which sudo) -E env $(ROOT_CARGO_ENV) $(shell which cargo) test --features packetcapture,asyncpacketcapture,ebpf,fim -- --nocapture --test-threads=1
	@echo "Running the ignored fanotify end-to-end tests (need root, which this target has)..."
	$(shell which sudo) -E env $(ROOT_CARGO_ENV) $(shell which cargo) test --features packetcapture,asyncpacketcapture,ebpf,fim --lib -- --ignored fanotify --nocapture --test-threads=1

linux_test_no_ebpf:
	$(shell which sudo) -E env $(ROOT_CARGO_ENV) $(shell which cargo) test --features packetcapture,asyncpacketcapture,fim -- --nocapture --test-threads=1

macos_test: macos_codesign_es
	@RC=0; sudo -E cargo test --features packetcapture,asyncpacketcapture,endpointsecurity,fim -- --nocapture --test-threads=1 || RC=$$?; \
	sudo chown -R $$(id -un) "$$HOME/.cargo" ./target 2>/dev/null || true; \
	exit $$RC

ios_test: ios

android_test: android

# Anomaly detection tests - run the security anomaly detection tests
anomaly_test:
	echo "Running anomaly detection tests"
	$(shell which cargo) test --features packetcapture,asyncpacketcapture --test anomaly_test -- --nocapture

metrics_test:
	echo "Running metrics tests"
	$(shell which cargo) test --features packetcapture,asyncpacketcapture --test metrics_test -- --nocapture

# Include anomaly tests in macOS test suite - use the macOS-specific version
macos_test_all: macos_test anomaly_test metrics_test

# Include anomaly tests in Linux test suite with eBPF
linux_test_all: linux_test anomaly_test metrics_test

# =============================================================================
# macOS → Linux test helpers
# =============================================================================
# Two options for running Linux tests from macOS:
#   1. Docker (quick, but limited eBPF support due to LinuxKit kernel)
#   2. Lima VM (full eBPF support with real Linux kernel)
# =============================================================================

# -----------------------------------------------------------------------------
# Option 1: Docker (limited eBPF - LinuxKit kernel doesn't support kprobes well)
# -----------------------------------------------------------------------------

LINUX_TEST_IMAGE ?= edamame_linux_test

.PHONY: docker_build_linux_test docker_linux_test

# Build the Docker test image
docker_build_linux_test:
	docker build -t $(LINUX_TEST_IMAGE) -f Dockerfile.linux-test .

# Run tests in Docker (eBPF tests will likely be skipped)
docker_linux_test: docker_build_linux_test
	@echo "============================================================"
	@echo "NOTE: Docker Desktop on macOS has limited eBPF support."
	@echo "      eBPF kprobe tests will likely be skipped."
	@echo "      For full eBPF testing, use: make lima_test"
	@echo "============================================================"
	@echo ""
	docker run --rm -i \
		--privileged \
		--cap-add=SYS_ADMIN \
		--cap-add=SYS_PTRACE \
		--security-opt seccomp=unconfined \
		-v $(CURDIR):/workspace \
		-v /sys/kernel/debug:/sys/kernel/debug \
		-v /sys/fs/bpf:/sys/fs/bpf \
		-w /workspace \
		$(LINUX_TEST_IMAGE) make linux_test

# Alias for backwards compatibility
linux_test_macos: docker_linux_test

# -----------------------------------------------------------------------------
# Option 2: Lima VM (full eBPF support - recommended for eBPF testing)
# -----------------------------------------------------------------------------

LIMA_VM_NAME ?= ebpf-test
LIMA_CONFIG  ?= Lima.linux-test.yml

.PHONY: lima_create lima_start lima_stop lima_delete lima_shell lima_test lima_status

# Check if Lima is installed
lima_check:
	@which limactl > /dev/null || (echo "Lima not installed. Install with: brew install lima" && exit 1)

# Create the Lima VM (only needs to be done once)
lima_create: lima_check
	@echo "Creating Lima VM '$(LIMA_VM_NAME)'..."
	@echo "This may take a few minutes on first run (downloading Ubuntu image)..."
	limactl create --name=$(LIMA_VM_NAME) $(LIMA_CONFIG)
	@echo ""
	@echo "VM created. Start it with: make lima_start"

# Start the Lima VM
lima_start: lima_check
	@if limactl list -q | grep -q "^$(LIMA_VM_NAME)$$"; then \
		echo "Starting Lima VM '$(LIMA_VM_NAME)'..."; \
		limactl start $(LIMA_VM_NAME); \
	else \
		echo "VM '$(LIMA_VM_NAME)' doesn't exist. Creating it first..."; \
		$(MAKE) lima_create; \
		limactl start $(LIMA_VM_NAME); \
	fi

# Stop the Lima VM
lima_stop: lima_check
	@echo "Stopping Lima VM '$(LIMA_VM_NAME)'..."
	-limactl stop $(LIMA_VM_NAME)

# Delete the Lima VM
lima_delete: lima_check
	@echo "Deleting Lima VM '$(LIMA_VM_NAME)'..."
	-limactl delete $(LIMA_VM_NAME)

# Open a shell in the Lima VM
lima_shell: lima_start
	limactl shell $(LIMA_VM_NAME)

# Show Lima VM status
lima_status: lima_check
	@echo "Lima VM status:"
	@limactl list
	@echo ""
	@if limactl list -q | grep -q "^$(LIMA_VM_NAME)$$"; then \
		echo "VM '$(LIMA_VM_NAME)' details:"; \
		limactl info $(LIMA_VM_NAME) 2>/dev/null || true; \
	fi

# Run Linux tests inside the Lima VM (recommended for eBPF testing)
lima_test: lima_start
	@echo "============================================================"
	@echo "Running Linux tests in Lima VM '$(LIMA_VM_NAME)'..."
	@echo "This provides full eBPF support with a real Linux kernel."
	@echo "============================================================"
	@echo ""
	limactl shell $(LIMA_VM_NAME) -- bash -c '\
		cd $(CURDIR) && \
		source $$HOME/.cargo/env && \
		cargo build --release --features packetcapture,asyncpacketcapture,ebpf --examples && \
		echo "" && \
		echo "=== eBPF Diagnostic Test ===" && \
		BINARY_PATH=./target/release/examples/check_ebpf ./tests/ebpf_test.sh && \
		echo "" && \
		echo "=== Running Full Test Suite ===" && \
		sudo -E env $(ROOT_CARGO_ENV) \
			$$HOME/.cargo/bin/cargo test --features packetcapture,asyncpacketcapture,ebpf -- --nocapture --test-threads=1 \
	'

# Quick eBPF-only test in Lima (skips non-eBPF tests)
lima_test_ebpf: lima_start
	@echo "Running eBPF-specific tests in Lima VM..."
	limactl shell $(LIMA_VM_NAME) -- bash -c '\
		cd $(CURDIR) && \
		source $$HOME/.cargo/env && \
		sudo -E env $(ROOT_CARGO_ENV) \
			$$HOME/.cargo/bin/cargo test --features packetcapture,asyncpacketcapture,ebpf test_ebpf -- --nocapture \
	'

# DNS eBPF test in Lima - tests DNS process attribution
lima_test_dns_ebpf: lima_start
	@echo "Running DNS eBPF tests in Lima VM..."
	limactl shell $(LIMA_VM_NAME) -- bash -c '\
		cd $(CURDIR) && \
		source $$HOME/.cargo/env && \
		cargo build --release --features packetcapture,asyncpacketcapture,ebpf --examples && \
		echo "=== DNS eBPF Check ===" && \
		sudo -E env $(ROOT_CARGO_ENV) $$HOME/.cargo/bin/cargo run --release --features packetcapture,asyncpacketcapture,ebpf --example check_dns_ebpf && \
		echo "" && \
		echo "=== DNS eBPF Integration Tests ===" && \
		sudo -E env $(ROOT_CARGO_ENV) \
			$$HOME/.cargo/bin/cargo test --features packetcapture,asyncpacketcapture,ebpf dns_ebpf -- --nocapture \
	'

# -----------------------------------------------------------------------------
# Option 3: Alpine Linux VM (test eBPF on musl libc)
# -----------------------------------------------------------------------------

ALPINE_VM_NAME ?= alpine-test
ALPINE_CONFIG  ?= Lima.alpine-test.yml

.PHONY: alpine_create alpine_start alpine_stop alpine_delete alpine_shell alpine_test alpine_status

# Create the Alpine VM
alpine_create: lima_check
	@echo "Creating Alpine Linux VM '$(ALPINE_VM_NAME)'..."
	limactl create --name=$(ALPINE_VM_NAME) $(ALPINE_CONFIG)
	@echo ""
	@echo "Alpine VM created. Start it with: make alpine_start"

# Start the Alpine VM
alpine_start: lima_check
	@if limactl list -q | grep -q "^$(ALPINE_VM_NAME)$$"; then \
		echo "Starting Alpine VM '$(ALPINE_VM_NAME)'..."; \
		limactl start $(ALPINE_VM_NAME); \
	else \
		echo "Alpine VM '$(ALPINE_VM_NAME)' doesn't exist. Creating it first..."; \
		$(MAKE) alpine_create; \
		limactl start $(ALPINE_VM_NAME); \
	fi

# Stop the Alpine VM
alpine_stop: lima_check
	@echo "Stopping Alpine VM '$(ALPINE_VM_NAME)'..."
	-limactl stop $(ALPINE_VM_NAME)

# Delete the Alpine VM
alpine_delete: lima_check
	@echo "Deleting Alpine VM '$(ALPINE_VM_NAME)'..."
	-limactl delete $(ALPINE_VM_NAME)

# Open a shell in the Alpine VM
alpine_shell: alpine_start
	limactl shell $(ALPINE_VM_NAME)

# Show Alpine VM status
alpine_status: lima_check
	@echo "Alpine VM status:"
	@limactl list | grep -E "NAME|$(ALPINE_VM_NAME)" || echo "Alpine VM not created"

# Run eBPF tests in Alpine VM
alpine_test: alpine_start
	@echo "============================================================"
	@echo "Running eBPF tests in Alpine Linux VM '$(ALPINE_VM_NAME)'..."
	@echo "Testing eBPF with musl libc (Alpine uses musl, not glibc)"
	@echo "============================================================"
	@echo ""
	limactl shell $(ALPINE_VM_NAME) -- sh -c '\
		cd $(CURDIR) && \
		. $$HOME/.cargo/env && \
		cargo build --release --features packetcapture,asyncpacketcapture,ebpf --examples && \
		BINARY_PATH=./target/release/examples/check_ebpf ./tests/ebpf_test.sh \
	'

# -----------------------------------------------------------------------------
# Option 4: Ubuntu 22.04 LTS (older glibc, common in production)
# -----------------------------------------------------------------------------

UBUNTU2204_VM_NAME ?= ubuntu2204-test
UBUNTU2204_CONFIG  ?= Lima.ubuntu2204-test.yml

.PHONY: ubuntu2204_create ubuntu2204_start ubuntu2204_stop ubuntu2204_delete ubuntu2204_test

ubuntu2204_create: lima_check
	@echo "Creating Ubuntu 22.04 VM '$(UBUNTU2204_VM_NAME)'..."
	limactl create --name=$(UBUNTU2204_VM_NAME) $(UBUNTU2204_CONFIG)

ubuntu2204_start: lima_check
	@if limactl list -q | grep -q "^$(UBUNTU2204_VM_NAME)$$"; then \
		limactl start $(UBUNTU2204_VM_NAME); \
	else \
		$(MAKE) ubuntu2204_create; \
		limactl start $(UBUNTU2204_VM_NAME); \
	fi

ubuntu2204_stop: lima_check
	-limactl stop $(UBUNTU2204_VM_NAME)

ubuntu2204_delete: lima_check
	-limactl delete $(UBUNTU2204_VM_NAME)

ubuntu2204_test: ubuntu2204_start
	@echo "Running eBPF tests on Ubuntu 22.04 LTS..."
	limactl shell $(UBUNTU2204_VM_NAME) -- bash -c '\
		cd $(CURDIR) && \
		source $$HOME/.cargo/env && \
		cargo build --release --features packetcapture,asyncpacketcapture,ebpf --examples && \
		BINARY_PATH=./target/release/examples/check_ebpf ./tests/ebpf_test.sh \
	'

# -----------------------------------------------------------------------------
# Option 5: Alpine 3.18 (older musl, stability testing)
# Note: Alpine 3.15 cloud images are no longer available
# -----------------------------------------------------------------------------

ALPINE318_VM_NAME ?= alpine318-test
ALPINE318_CONFIG  ?= Lima.alpine315-test.yml

.PHONY: alpine318_create alpine318_start alpine318_stop alpine318_delete alpine318_test

alpine318_create: lima_check
	@echo "Creating Alpine 3.18 VM '$(ALPINE318_VM_NAME)'..."
	limactl create --name=$(ALPINE318_VM_NAME) $(ALPINE318_CONFIG)

alpine318_start: lima_check
	@if limactl list -q | grep -q "^$(ALPINE318_VM_NAME)$$"; then \
		limactl start $(ALPINE318_VM_NAME); \
	else \
		$(MAKE) alpine318_create; \
		limactl start $(ALPINE318_VM_NAME); \
	fi

alpine318_stop: lima_check
	-limactl stop $(ALPINE318_VM_NAME)

alpine318_delete: lima_check
	-limactl delete $(ALPINE318_VM_NAME)

alpine318_test: alpine318_start
	@echo "Running eBPF tests on Alpine 3.18..."
	limactl shell $(ALPINE318_VM_NAME) -- sh -c '\
		cd $(CURDIR) && \
		. $$HOME/.cargo/env && \
		echo "=== Alpine 3.18 Environment ===" && \
		echo "Kernel: $$(uname -r)" && \
		cat /etc/alpine-release && \
		sudo -E env $(ROOT_CARGO_ENV) \
			$$HOME/.cargo/bin/cargo test --features packetcapture,asyncpacketcapture,ebpf test_ebpf_availability -- --nocapture \
	'

# Alias for backwards compatibility
alpine315_test: alpine318_test

# -----------------------------------------------------------------------------
# Option 6: Ubuntu 20.04 LTS (oldest supported, kernel 5.4)
# -----------------------------------------------------------------------------

UBUNTU2004_VM_NAME ?= ubuntu2004-test
UBUNTU2004_CONFIG  ?= Lima.ubuntu2004-test.yml

.PHONY: ubuntu2004_create ubuntu2004_start ubuntu2004_stop ubuntu2004_delete ubuntu2004_test

ubuntu2004_create: lima_check
	@echo "Creating Ubuntu 20.04 VM '$(UBUNTU2004_VM_NAME)'..."
	limactl create --name=$(UBUNTU2004_VM_NAME) $(UBUNTU2004_CONFIG)

ubuntu2004_start: lima_check
	@if limactl list -q | grep -q "^$(UBUNTU2004_VM_NAME)$$"; then \
		limactl start $(UBUNTU2004_VM_NAME); \
	else \
		$(MAKE) ubuntu2004_create; \
		limactl start $(UBUNTU2004_VM_NAME); \
	fi

ubuntu2004_stop: lima_check
	-limactl stop $(UBUNTU2004_VM_NAME)

ubuntu2004_delete: lima_check
	-limactl delete $(UBUNTU2004_VM_NAME)

ubuntu2004_test: ubuntu2004_start
	@echo "Running eBPF tests on Ubuntu 20.04 LTS (kernel 5.4)..."
	limactl shell $(UBUNTU2004_VM_NAME) -- bash -c '\
		cd $(CURDIR) && \
		source $$HOME/.cargo/env && \
		cargo build --release --features packetcapture,asyncpacketcapture,ebpf --examples && \
		BINARY_PATH=./target/release/examples/check_ebpf ./tests/ebpf_test.sh \
	'

# =============================================================================
# Test all distributions
# =============================================================================

.PHONY: test_all_distros stop_all_vms

test_all_distros:
	@echo "Testing eBPF on all supported distributions..."
	@echo ""
	@echo "=== Ubuntu 24.04 (latest) ===" && $(MAKE) lima_test_ebpf && echo "✅ PASSED" || echo "❌ FAILED"
	@echo "=== Ubuntu 22.04 LTS ===" && $(MAKE) ubuntu2204_test && echo "✅ PASSED" || echo "❌ FAILED"
	@echo "=== Ubuntu 20.04 LTS ===" && $(MAKE) ubuntu2004_test && echo "✅ PASSED" || echo "❌ FAILED"
	@echo "=== Alpine 3.20 (latest) ===" && $(MAKE) alpine_test && echo "✅ PASSED" || echo "❌ FAILED"
	@echo "=== Alpine 3.18 ===" && $(MAKE) alpine318_test && echo "✅ PASSED" || echo "❌ FAILED"
	@echo ""
	@echo "All distribution tests complete!"

stop_all_vms:
	@echo "Stopping all Lima VMs..."
	-limactl stop ebpf-test
	-limactl stop ubuntu2204-test
	-limactl stop ubuntu2004-test
	-limactl stop alpine-test
	-limactl stop alpine318-test
	@echo "All VMs stopped."

# =============================================================================
# Recommended workflow for macOS developers:
# =============================================================================
#
# First time setup:
#   1. Install Lima: brew install lima
#   2. Create VMs:   make lima_create        (Ubuntu 24.04 - recommended)
#                    make ubuntu2204_create  (Ubuntu 22.04 LTS)
#                    make ubuntu2004_create  (Ubuntu 20.04 LTS)
#                    make alpine_create      (Alpine 3.20)
#                    make alpine318_create   (Alpine 3.18)
#
# Running tests:
#   - Ubuntu 24.04:  make lima_test_ebpf     (recommended - latest)
#   - Ubuntu 22.04:  make ubuntu2204_test    (LTS production)
#   - Ubuntu 20.04:  make ubuntu2004_test    (older LTS)
#   - Alpine 3.20:   make alpine_test        (latest musl)
#   - Alpine 3.18:   make alpine318_test     (older musl)
#   - All distros:   make test_all_distros   (test everything)
#
# VM management:
#   - List all:      limactl list
#   - Stop all:      make stop_all_vms
# =============================================================================
