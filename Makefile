SHELL := /usr/bin/env bash

all: .packaging dockerfiles ## Auto-detect host distro and build packages just for this host
	@set -euo pipefail; \
	. /etc/os-release; \
	ID="$$ID"; VER="$${VERSION_ID:-}"; LIKE="$${ID_LIKE:-}"; \
	TARGET=""; \
	echo "Detecting host distro: ID=$$ID VERSION_ID=$$VER ID_LIKE=$$LIKE"; \
	\
	case "$$ID" in \
	  ubuntu) \
	    case "$$VER" in \
	      22.04*) TARGET="ubuntu22.04" ;; \
	      24.04*) TARGET="ubuntu24.04" ;; \
	      25.10*) TARGET="ubuntu25.10" ;; \
	      26.04*) TARGET="ubuntu26.04" ;; \
	    esac ;; \
	  linuxmint) \
	    case "$$VER" in \
	      21.*) TARGET="ubuntu22.04" ;; \
	      22*|23*) TARGET="ubuntu24.04" ;; \
	    esac ;; \
	  debian) \
	    case "$$VER" in \
	      12*|12.*) TARGET="debian12" ;; \
	      13*|13.*) TARGET="debian13" ;; \
	    esac ;; \
	  rocky|almalinux|rhel|ol|oraclelinux|centos|centos_stream|centos-stream) \
	    major=$$(echo "$$VER" | awk -F. '{print $$1}'); \
	    case "$$major" in \
	      8) TARGET="rocky8" ;; \
	      9) TARGET="rocky9" ;; \
	      10) TARGET="rocky10" ;; \
	    esac ;; \
	  fedora) \
	    case "$$VER" in \
	      43*) TARGET="fedora43" ;; \
	      44*) TARGET="fedora44" ;; \
	      45*) TARGET="fedora45" ;; \
	      *) TARGET="rawhide" ;; \
	    esac ;; \
	  sles|sled|sle_micro|suse|suse-linux-enterprise) \
	    case "$$VER" in \
	      15.7*|15-SP7*) TARGET="sle15sp7" ;; \
	      16*|16.*) TARGET="sle16" ;; \
	    esac ;; \
	  opensuse-leap) \
	    case "$$VER" in \
	      15.7*) TARGET="sle15sp7" ;; \
	    esac ;; \
	  opensuse-tumbleweed) TARGET="tumbleweed" ;; \
	  gentoo)         TARGET="gentoo" ;; \
	  arch|archlinux|manjaro|cachyos) TARGET="arch" ;; \
	  amzn)          case "$$VER" in 2023) TARGET="amzn2023" ;; esac ;; \
	esac; \
	\
	if [ -z "$$TARGET" ] && command -v pacman >/dev/null 2>&1; then \
	  TARGET="arch"; \
	fi; \
	\
	if [ -z "$$TARGET" ]; then \
	  echo "Error: unsupported or unmapped distro: $$ID $$VER"; \
	  exit 2; \
	fi; \
	\
	case " $(ALL_PACKAGE_TARGETS) " in \
	  *" $$TARGET "*) ;; \
	  *) echo "Error: no packaging rule for '$$TARGET' (supported: $(ALL_PACKAGE_TARGETS))"; exit 3 ;; \
	esac; \
	\
	echo "Building packages for target '$$TARGET'…"; \
	$(MAKE) $$TARGET; \
	echo "Packages written to ./packaging/"

test: test-hsm-pin-init test-daemon-postinst test-cargo-vet-review test-build-options dockerfiles ## Run shell regressions and cargo tests in a container
	mkdir -p target/test
	$(DOCKER) build -t himmelblau-test-build -f images/Dockerfile.test .
	$(DOCKER) run --rm --security-opt label=disable -it \
                -v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/test:/himmelblau/target \
                himmelblau-test-build

.PHONY: test-hsm-pin-init
test-hsm-pin-init: ## Run isolated HSM PIN initializer regressions
	python3 scripts/test_hsm_pin_init.py

.PHONY: test-daemon-postinst
test-daemon-postinst: ## Run isolated daemon post-install regressions
	python3 scripts/test_daemon_postinst.py

.PHONY: test-cargo-vet-review
test-cargo-vet-review: ## Run offline cargo-vet review assistant regressions
	python3 scripts/test_cargo_vet_review.py

.PHONY: test-build-options
test-build-options: ## Run isolated package and configuration generator regressions
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts/test_daemon_packaging.py scripts/test_gen_dockerfiles.py scripts/test_gen_dockerfiles_orchestrator.py scripts/test_orchestrator_config_options.py

FLATPAK_ARGS ?=

.PHONY: flatpak flatpak-install flatpak-run flatpak-check flatpak-clean test-flatpak
flatpak: ## Build this working tree as a Workspace Flatpak in packaging/flatpak (no install)
	python3 scripts/flatpak.py build $(FLATPAK_ARGS)

flatpak-install: ## Install the built Workspace Flatpak for the current user on the test machine
	python3 scripts/flatpak.py install $(FLATPAK_ARGS)

flatpak-run: ## Launch the installed Workspace Flatpak on a Wayland test desktop
	python3 scripts/flatpak.py run $(FLATPAK_ARGS)

flatpak-check: ## Check the built Flatpak against its runtime without launching a session
	python3 scripts/flatpak.py check $(FLATPAK_ARGS)

flatpak-clean: ## Remove Workspace build output and caches (preserve installed application data)
	python3 scripts/flatpak.py clean $(FLATPAK_ARGS)

test-flatpak: ## Run Workspace packaging, supervisor and browser callback regressions
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts/test_flatpak_build.py
	PYTHONPATH=src/workspace PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s src/workspace/tests
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s platform/flatpak/browser-auth -p 'test_*.py'
	node --test platform/flatpak/browser-auth/test_callback.cjs

test-selinux: ## Test the SELinux policy to ensure it builds
	./scripts/test_selinux_policy.py --fix -v --distros rocky8,rocky9,rocky10,fedora43,fedora44,fedora45,tumbleweed,sle16

clean: ## Remove cargo build artifacts
	cargo clean

setup-hooks: ## Configure git to use project hooks (SELinux, docs-xml, Cargo.nix regen)
	git config core.hooksPath .githooks
	@echo "Git hooks configured. Pre-commit hook will:"
	@echo "  - Run 'make test-selinux' when SELinux policy files are changed"
	@echo "  - Auto-regenerate NixOS options/man page when XML definitions change"
	@echo "  - Run 'nix run nixpkgs#crate2nix -- generate' when Cargo.lock changes"

crate2nix-generate: ## Regenerate Cargo.nix
	nix run nixpkgs#crate2nix -- generate

PLATFORM := $(shell grep '^ID=' /etc/os-release | awk -F= '{ print $$2 }' | tr -d '"')

DOCKER := $(shell command -v podman || command -v docker)
NIX := $(shell command -v nix)
ORCHESTRATOR_CONTAINER_IMAGE ?= localhost/himmelblau/playwright-orchestrator:latest
ORCHESTRATOR_CONTAINER_DIRECTORY ?= src/orchestrator/container
export WITH_ORCHESTRATOR ?= 0
ORCHESTRATOR_FLAG := $(if $(filter 1,$(WITH_ORCHESTRATOR)),--with-orchestrator,)

# Optional: Mount local libhimmelblau for development testing
# Usage: LIBHIMMELBLAU_LOCAL=/path/to/libhimmelblau make ubuntu24.04
ifdef LIBHIMMELBLAU_LOCAL
  LIBHIMMELBLAU_MOUNT := -v $(LIBHIMMELBLAU_LOCAL):/libhimmelblau
  LIBHIMMELBLAU_BUILD_ARG := --build-arg "CARGO_PATCH_ARG=--config 'patch.crates-io.libhimmelblau.path=\"/libhimmelblau\"'"
  PATCH_LIBHIMMELBLAU := --patch-libhimmelblau
  $(info Using local libhimmelblau from: $(LIBHIMMELBLAU_LOCAL))
  $(info LIBHIMMELBLAU_BUILD_ARG: $(LIBHIMMELBLAU_BUILD_ARG))
else
  LIBHIMMELBLAU_MOUNT :=
  LIBHIMMELBLAU_BUILD_ARG :=
  PATCH_LIBHIMMELBLAU :=
endif

.packaging:
	mkdir -p ./packaging/

nix: .packaging ## Build Nix packages into ./packaging/
	echo "Building nix packages"
	for v in himmelblau himmelblau-desktop; do \
		$(NIX) --extra-experimental-features 'nix-command flakes' build ".#$$v" --out-link ./packaging/nix-$$v-result; \
	done

DEB_TARGETS := ubuntu22.04 ubuntu24.04 ubuntu25.10 ubuntu26.04 debian12 debian13
RPM_TARGETS := rocky8 rocky9 rocky10 tumbleweed rawhide fedora43 fedora44 fedora45 amzn2023
SLE_TARGETS := sle15sp7 sle16
GENTOO_TARGETS := gentoo
ARCH_TARGETS := arch
ALL_PACKAGE_TARGETS := $(DEB_TARGETS) $(RPM_TARGETS) $(SLE_TARGETS) $(GENTOO_TARGETS) $(ARCH_TARGETS)

# ARM64 (aarch64) targets — rocky8 excluded (EOL, no aarch64 builds)
DEB_ARM64_TARGETS := $(addprefix arm64-,$(DEB_TARGETS))
RPM_ARM64_TARGETS := $(addprefix arm64-,$(filter-out rocky8,$(RPM_TARGETS)))
SLE_ARM64_TARGETS := $(addprefix arm64-,$(SLE_TARGETS))
ALL_ARM64_TARGETS := $(DEB_ARM64_TARGETS) $(RPM_ARM64_TARGETS) $(SLE_ARM64_TARGETS)

install: ## Install packages from ./packaging onto this host (apt/dnf/yum/zypper/pacman auto-detected)
	@set -euo pipefail; \
	. /etc/os-release; \
	ID="$${ID}"; \
	PKGTYPE=""; RPM_SUFFIX=""; INSTALL_CMD=""; \
	case "$$ID" in \
	  ubuntu|linuxmint|debian) \
		PKGTYPE="deb"; INSTALL_CMD='apt-get update && apt-get install -y ./packaging/*.deb' ;; \
	  rocky|almalinux|rhel|ol|oraclelinux|centos|centos_stream|centos-stream|fedora|sles|sled|sle_micro|suse|suse-linux-enterprise|opensuse-leap|opensuse-tumbleweed) \
		PKGTYPE="rpm"; INSTALL_CMD='(command -v dnf >/dev/null && dnf -y install ./packaging/*.rpm) || \
		                            (command -v yum >/dev/null && yum -y localinstall ./packaging/*.rpm) || \
		                            (command -v zypper >/dev/null && zypper --non-interactive --no-gpg-checks in ./packaging/*.rpm)';; \
	  gentoo) \
		PKGTYPE="gentoo"; INSTALL_CMD='python3 scripts/install_local.py --no-build --destdir $(DESTDIR)/';; \
	  arch|archlinux|manjaro|cachyos) \
		PKGTYPE="arch"; INSTALL_CMD='pacman -U --noconfirm ./packaging/himmelblau-[0-9]*.pkg.tar.zst';; \
	esac; \
	if [ -z "$$PKGTYPE" ] && command -v pacman >/dev/null 2>&1; then \
		PKGTYPE="arch"; INSTALL_CMD='pacman -U --noconfirm ./packaging/himmelblau-[0-9]*.pkg.tar.zst'; \
	fi; \
	if [ -z "$$PKGTYPE" ]; then echo "Error: unknown distro family for install"; exit 2; fi; \
	if [ "$$PKGTYPE" = "deb" ]; then \
	  ls ./packaging/*.deb >/dev/null 2>&1 || { echo "Error: no .deb packages in ./packaging/ — run 'make' first"; exit 4; }; \
	elif [ "$$PKGTYPE" = "rpm" ]; then \
	  ls ./packaging/*.rpm >/dev/null 2>&1 || { echo "Error: no .rpm packages in ./packaging/ — run 'make' first"; exit 4; }; \
	elif [ "$$PKGTYPE" = "arch" ]; then \
	  ls ./packaging/himmelblau-[0-9]*.pkg.tar.zst >/dev/null 2>&1 || { echo "Error: no Arch core package in ./packaging/ — run 'make arch' first"; exit 4; }; \
	fi; \
	echo "Installing..."; \
	sh -c "$$INSTALL_CMD"; \
	echo "Install complete."

uninstall: ## Uninstall Himmelblau packages from this host (apt/dnf/yum/zypper/pacman auto-detected)
	@set -e; \
	PM=""; PKGTYPE=""; \
	if command -v apt-get >/dev/null 2>&1; then \
		PKGTYPE="deb"; PM="sudo apt-get remove -y"; \
	elif command -v dnf >/dev/null 2>&1; then \
		PKGTYPE="rpm"; PM="sudo dnf remove -y"; \
	elif command -v yum >/dev/null 2>&1; then \
		PKGTYPE="rpm"; PM="sudo yum remove -y"; \
	elif command -v zypper >/dev/null 2>&1; then \
		PKGTYPE="rpm"; PM="sudo zypper rm -y"; \
	elif command -v pacman >/dev/null 2>&1; then \
		PKGTYPE="arch"; PM="sudo pacman -Rns --noconfirm"; \
	else \
		echo "Error: no supported package manager found (apt/dnf/yum/zypper/pacman)."; exit 2; \
	fi; \
	if [ "$$PKGTYPE" = "arch" ]; then \
		pkgs="himmelblau"; \
		installed=$$(pacman -Qq) || { echo "Error: cannot query installed Arch packages."; exit 1; }; \
		if printf '%s\n' "$$installed" | grep -Fxq himmelblau-collabora; then \
			sudo env -u DPKG_ROOT sh src/collabora/platform/prerm remove; \
			pkgs="$$pkgs himmelblau-collabora"; \
		fi; \
	else \
		pkgs="himmelblau himmelblau-orchestrator himmelblau-apparmor himmelblau-broker himmelblau-qr-greeter himmelblau-selinux himmelblau-sshd-config himmelblau-sso himmelblau-sso-policies nss-himmelblau pam-himmelblau"; \
		if [ "$$PKGTYPE" = "deb" ]; then \
			installed=$$(dpkg-query -W -f='$${Package} $${db:Status-Status}\n') || { echo "Error: cannot query installed Debian packages."; exit 1; }; \
			if printf '%s\n' "$$installed" | awk '$$1 == "himmelblau-collabora" && $$2 != "not-installed" && $$2 != "config-files" { found = 1 } END { exit !found }'; then pkgs="$$pkgs himmelblau-collabora"; fi; \
		else \
			installed=$$(rpm -qa --qf '%{NAME}\n') || { echo "Error: cannot query installed RPM packages."; exit 1; }; \
			if printf '%s\n' "$$installed" | grep -Fxq himmelblau-collabora; then pkgs="$$pkgs himmelblau-collabora"; fi; \
		fi; \
	fi; \
	echo "Removing: $$pkgs"; \
	$$PM $$pkgs; \
	echo "Uninstall complete."

dockerfiles:
	python3 scripts/gen_dockerfiles.py --out ./images/ $(PATCH_LIBHIMMELBLAU) $(ORCHESTRATOR_FLAG)

dockerfiles-arm64:
	python3 scripts/gen_dockerfiles.py --out ./images/ --arch arm64 $(PATCH_LIBHIMMELBLAU) $(ORCHESTRATOR_FLAG)

orchestrator-container: ## Build the local orchestrator Playwright container image
	pushd $(ORCHESTRATOR_CONTAINER_DIRECTORY) && $(DOCKER) build -t $(ORCHESTRATOR_CONTAINER_IMAGE) .

deb-servicefiles:
	python3 ./scripts/gen_servicefiles.py --out ./platform/debian/ --orchestrator-apparmor-profile himmelblau-orchestrator-container

rpm-servicefiles:
	python3 ./scripts/gen_servicefiles.py --out ./platform/opensuse/ $(if $(ORCHESTRATOR_APPARMOR_PROFILE),--orchestrator-apparmor-profile $(ORCHESTRATOR_APPARMOR_PROFILE),)

authselect:
	python3 ./scripts/gen_authselect.py --root=./ --aad-tool=./target/release/aad-tool --output-dir=./platform/el/authselect/

.PHONY: package deb rpm $(DEB_TARGETS) $(RPM_TARGETS) ${SLE_TARGETS} $(GENTOO_TARGETS) $(ARCH_TARGETS) dockerfiles dockerfiles-arm64 orchestrator-container deb-servicefiles rpm-servicefiles authselect conf-examples install uninstall help sbom man arm64 deb-arm64 rpm-arm64 $(ALL_ARM64_TARGETS)

check-licenses: ## Validate dependant licenses comply with GPLv3
	cargo deny -V >/dev/null || (echo "cargo-deny required" && cargo install cargo-deny)
	cargo deny --all-features check licenses

vet: ## Interactive dependency review with AI analysis
	cargo vet -V >/dev/null || (echo "cargo-vet required" && cargo install cargo-vet)
	cargo vet regenerate imports
	@python3 scripts/cargo_vet_review.py --auto-exempt

sbom: .packaging ## Generate a Software Bill of Materials
	cargo sbom -V >/dev/null || (echo "cargo-sbom required" && cargo install cargo-sbom)
	cargo sbom > ./packaging/sbom.json

check-barely-used: ## Detect barely-used dependencies (high-cost + shallow-usage)
	@cargo bloat -V >/dev/null 2>&1 || (echo "cargo-bloat required" && cargo install cargo-bloat)
	@cargo-diet --version >/dev/null 2>&1 || (echo "cargo-diet required" && cargo install cargo-diet)
	@echo "Analyzing dependency usage patterns..."
	@PATH="$$HOME/.cargo/bin:$$PATH" python3 scripts/check_barely_used_deps.py --format=human --mode=both

check-shallow: ## Detect shallow-usage dependencies only
	@echo "Analyzing shallow usage patterns..."
	@PATH="$$HOME/.cargo/bin:$$PATH" python3 scripts/check_barely_used_deps.py --format=human --mode=shallow-usage

check-high-cost: ## Detect high-cost dependencies only (original analysis)
	@cargo bloat -V >/dev/null 2>&1 || (echo "cargo-bloat required" && cargo install cargo-bloat)
	@cargo-diet --version >/dev/null 2>&1 || (echo "cargo-diet required" && cargo install cargo-diet)
	@echo "Analyzing high-cost dependencies..."
	@PATH="$$HOME/.cargo/bin:$$PATH" python3 scripts/check_barely_used_deps.py --format=human --mode=high-cost

package: deb rpm sbom ## Build packages for all supported distros (DEB+RPM)
	ls ./packaging/

man: ## Generate the himmelblau.conf man page
	python3 src/common/scripts/gen_param_code.py --gen-man --man-output man/man5/himmelblau.conf.5 $(ORCHESTRATOR_FLAG)

conf-examples: ## Generate himmelblau.conf example files
	python3 src/common/scripts/gen_param_code.py \
		--gen-conf-example --conf-example-output target/config/himmelblau.conf.example \
		--gen-debian-conf-example --debian-conf-example-output target/debian/himmelblau.conf.example \
		$(ORCHESTRATOR_FLAG)

# ---- failure tracking (used by deb/rpm/package) ----
FAIL_DIR := $(CURDIR)/target/fail
FAIL_FILE := $(FAIL_DIR)/failures.txt
MISS_FILE := $(FAIL_DIR)/no_artifacts.txt

deb: .packaging dockerfiles ## Build all DEB targets (continue on failure, summarize)
	@set -e; mkdir -p "$(FAIL_DIR)"; rm -f "$(FAIL_FILE)" "$(MISS_FILE)"; \
	for t in $(DEB_TARGETS); do \
	  echo "==== [DEB] Building $$t ===="; \
	  mark="$$(mktemp)"; \
	  if $(MAKE) --no-print-directory $$t; then :; else \
	    echo "$$t" >> "$(FAIL_FILE)"; echo "FAIL: $$t build failed"; rm -f "$$mark"; continue; \
	  fi; \
	  cnt=$$(find ./packaging -type f -newer "$$mark" -name "himmelblau_*-$${t}*_amd64.deb" | wc -l); \
	  if [ "$$cnt" -gt 0 ]; then \
	    echo "OK: $$t produced .deb(s)"; \
	  else \
	    echo "$$t" >> "$(MISS_FILE)"; echo "WARN: $$t produced no .deb artifacts"; \
	  fi; \
	  rm -f "$$mark"; \
	done

rpm: .packaging dockerfiles ## Build all RPM targets; continue on failure; then sign whatever exists
	@set -e; mkdir -p "$(FAIL_DIR)"; : > /dev/null; \
	for t in $(RPM_TARGETS) $(SLE_TARGETS); do \
	  echo "==== [RPM] Building $$t ===="; \
	  mark="$$(mktemp)"; \
	  if $(MAKE) --no-print-directory $$t; then :; else \
	    echo "$$t" >> "$(FAIL_FILE)"; echo "FAIL: $$t build failed"; rm -f "$$mark"; continue; \
	  fi; \
	  cnt=$$(find ./packaging -type f -newer "$$mark" -name "*-$$t.rpm" | wc -l); \
	  if [ "$$cnt" -gt 0 ]; then \
	    echo "OK: $$t produced .rpm(s)"; \
	  else \
	    echo "$$t" >> "$(MISS_FILE)"; echo "WARN: $$t produced no .rpm artifacts"; \
	  fi; \
	  rm -f "$$mark"; \
	done; \
	$(MAKE) --no-print-directory sign-rpms

# Load GPG key IDs from ~/.himmelblau-signing.conf (if present)
GPG_CONF_FILE := $(HOME)/.himmelblau-signing.conf

ifneq ("$(wildcard $(GPG_CONF_FILE))","")
  include $(GPG_CONF_FILE)
else
  $(warning No $(GPG_CONF_FILE) found; using dummy placeholders)
  GPG_KEY_RSA_EL8   := UNSPECIFIED_RSA_KEY
  GPG_KEY_ED25519   := UNSPECIFIED_ED25519_KEY
endif

# Sign EL8/SLE15 with RSA (older rpm doesn’t support Ed25519)
sign-el8-sle:
	@set -e; shopt -s nullglob; \
	el8_sle_pkgs=(./packaging/*rocky8*.rpm); \
	if [ $${#el8_sle_pkgs[@]} -gt 0 ]; then \
	  echo "Signing EL8 with $(GPG_KEY_RSA_EL8)"; \
	  rpmsign --define "_gpg_name $(GPG_KEY_RSA_EL8)" --addsign "$${el8_sle_pkgs[@]}"; \
	else \
	  echo "No EL8 RPMs to sign."; \
	fi

# Sign everything else with Ed25519
sign-others:
	@set -e; shopt -s nullglob; \
	all=(./packaging/*.rpm); \
	excl=(./packaging/*rocky8*.rpm); \
	sign_list=(); \
	for f in "$${all[@]}"; do \
	  skip=0; for e in "$${excl[@]}"; do [[ "$$f" == "$$e" ]] && skip=1 && break; done; \
	  [ $$skip -eq 0 ] && sign_list+=("$$f"); \
	done; \
	if [ $${#sign_list[@]} -gt 0 ]; then \
	  echo "Signing non-EL8 with $(GPG_KEY_ED25519)"; \
	  rpmsign --define "_gpg_name $(GPG_KEY_ED25519)" --addsign "$${sign_list[@]}"; \
	else \
	  echo "No non-EL8 RPMs to sign."; \
	fi

sign-rpms: sign-el8-sle sign-others

$(DEB_TARGETS): %: .packaging dockerfiles
	@echo "Building Ubuntu $@ packages"
	mkdir -p target/$@
	$(DOCKER) build $(LIBHIMMELBLAU_BUILD_ARG) -t himmelblau-$@-build -f images/Dockerfile.$@ .
	$(DOCKER) run --rm --security-opt label=disable -it \
		-e DEB_REVISION_APPEND=$(DEB_REVISION_APPEND) \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/$@:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-$@-build
	$(DOCKER) run --rm --security-opt label=disable -it \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/$@:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-$@-build /bin/sh -c \
			'mv ./target/debian/*.deb ./packaging/'

$(RPM_TARGETS): %: .packaging dockerfiles
	@echo "Building $@ RPM packages"
	mkdir -p target/$@
	$(DOCKER) build $(LIBHIMMELBLAU_BUILD_ARG) -t himmelblau-$@-build -f images/Dockerfile.$@ .
	$(DOCKER) run --rm --security-opt label=disable -it \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/$@:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-$@-build
	$(DOCKER) run --rm --security-opt label=disable -it \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/$@:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-$@-build /bin/sh -c \
			'for f in ./target/generate-rpm/*.rpm; do \
				mv $$f $${f%.rpm}-$@.rpm; \
			done && mv ./target/generate-rpm/*.rpm ./packaging/'

$(SLE_TARGETS): %: .packaging dockerfiles
	@echo "Building $@ SLE RPM packages"
	mkdir -p target/$@
	$(DOCKER) build $(LIBHIMMELBLAU_BUILD_ARG) -t himmelblau-$@-build -f images/Dockerfile.$@ .
	$(DOCKER) run --rm --security-opt label=disable -it \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/$@:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-$@-build
	$(DOCKER) run --rm --security-opt label=disable -it \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/$@:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-$@-build /bin/sh -c \
			'for f in ./target/generate-rpm/*.rpm; do \
				mv $$f $${f%.rpm}-$@.rpm; \
			done && mv ./target/generate-rpm/*.rpm ./packaging/'

$(GENTOO_TARGETS): %: .packaging dockerfiles
	@echo "Generating $@ ebuild"
	$(DOCKER) build -t himmelblau-$@-build -f images/Dockerfile.$@ .
	$(DOCKER) run --rm --security-opt label=disable \
		-v $(CURDIR):/himmelblau \
		himmelblau-$@-build
	@echo "Building from local sources..."
	python3 scripts/gen_servicefiles.py --out ./platform/opensuse/
	cargo build --release --features tpm
	strip -s target/release/*.so 2>/dev/null || true
	strip -s target/release/aad-tool target/release/himmelblaud target/release/himmelblaud_tasks target/release/broker target/release/linux-entra-sso 2>/dev/null || true

$(ARCH_TARGETS): %: .packaging dockerfiles
	@echo "Building $@ package"
	mkdir -p target/$@
	$(DOCKER) build $(LIBHIMMELBLAU_BUILD_ARG) -t himmelblau-$@-build -f images/Dockerfile.$@ .
	$(DOCKER) run --rm --security-opt label=disable \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/$@:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-$@-build

# ---- ARM64 (aarch64) build targets -------------------------------------------
# Uses docker buildx with QEMU emulation to build natively for arm64.
# Prerequisites:
#   docker run --rm --privileged multiarch/qemu-user-static --reset -p yes
#   docker buildx create --name himmelblau-arm64 --use  (or use default builder)
#
# Usage:
#   make arm64-ubuntu24.04      # build one distro for arm64
#   make deb-arm64              # build all DEB targets for arm64
#   make rpm-arm64              # build all RPM targets for arm64
#   make arm64                  # build all arm64 targets

DOCKER_BUILDX := $(DOCKER) buildx build --platform linux/arm64 --load

arm64: .packaging dockerfiles-arm64 deb-arm64 rpm-arm64 ## Build all ARM64 packages

deb-arm64: .packaging dockerfiles-arm64 ## Build all DEB targets for ARM64
	@set -e; mkdir -p "$(FAIL_DIR)"; rm -f "$(FAIL_FILE)" "$(MISS_FILE)"; \
	for t in $(DEB_ARM64_TARGETS); do \
	  echo "==== [DEB-ARM64] Building $$t ===="; \
	  mark="$$(mktemp)"; \
	  if $(MAKE) --no-print-directory $$t; then :; else \
	    echo "$$t" >> "$(FAIL_FILE)"; echo "FAIL: $$t build failed"; rm -f "$$mark"; continue; \
	  fi; \
	  cnt=$$(find ./packaging -type f -newer "$$mark" -name "himmelblau_*_arm64.deb" | wc -l); \
	  if [ "$$cnt" -gt 0 ]; then \
	    echo "OK: $$t produced .deb(s)"; \
	  else \
	    echo "$$t" >> "$(MISS_FILE)"; echo "WARN: $$t produced no .deb artifacts"; \
	  fi; \
	  rm -f "$$mark"; \
	done

rpm-arm64: .packaging dockerfiles-arm64 ## Build all RPM targets for ARM64
	@set -e; mkdir -p "$(FAIL_DIR)"; : > /dev/null; \
	for t in $(RPM_ARM64_TARGETS) $(SLE_ARM64_TARGETS); do \
	  echo "==== [RPM-ARM64] Building $$t ===="; \
	  mark="$$(mktemp)"; \
	  if $(MAKE) --no-print-directory $$t; then :; else \
	    echo "$$t" >> "$(FAIL_FILE)"; echo "FAIL: $$t build failed"; rm -f "$$mark"; continue; \
	  fi; \
	  distro=$$(echo "$$t" | sed 's/^arm64-//'); \
	  cnt=$$(find ./packaging -type f -newer "$$mark" -name "*-$${distro}.aarch64.rpm" | wc -l); \
	  if [ "$$cnt" -gt 0 ]; then \
	    echo "OK: $$t produced .rpm(s)"; \
	  else \
	    echo "$$t" >> "$(MISS_FILE)"; echo "WARN: $$t produced no .rpm artifacts"; \
	  fi; \
	  rm -f "$$mark"; \
	done

# ARM64 DEB build rules — cross-compile on amd64 (no QEMU emulation)
$(DEB_ARM64_TARGETS): arm64-%: .packaging dockerfiles-arm64
	@distro=$*; \
	echo "Building ARM64 $$distro DEB packages (cross-compilation)"; \
	mkdir -p target/arm64-$$distro
	$(DOCKER) build $(LIBHIMMELBLAU_BUILD_ARG) \
		-t himmelblau-arm64-$*-build \
		-f images/Dockerfile.$*.arm64 .
	$(DOCKER) run --rm --security-opt label=disable \
		-e DEB_REVISION_APPEND=$(DEB_REVISION_APPEND) \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/arm64-$*:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-arm64-$*-build
	$(DOCKER) run --rm --security-opt label=disable \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/arm64-$*:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-arm64-$*-build /bin/sh -c \
			'mv ./target/debian/*.deb ./packaging/'

# ARM64 RPM build rules (non-SLE)
$(RPM_ARM64_TARGETS): arm64-%: .packaging dockerfiles-arm64
	@distro=$*; \
	echo "Building ARM64 $$distro RPM packages"; \
	mkdir -p target/arm64-$$distro
	$(DOCKER_BUILDX) $(LIBHIMMELBLAU_BUILD_ARG) \
		-t himmelblau-arm64-$*-build \
		-f images/Dockerfile.$*.arm64 .
	$(DOCKER) run --rm --security-opt label=disable --platform linux/arm64 \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/arm64-$*:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-arm64-$*-build
	$(DOCKER) run --rm --security-opt label=disable --platform linux/arm64 \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/arm64-$*:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-arm64-$*-build /bin/sh -c \
			'for f in ./target/generate-rpm/*.rpm; do \
				mv $$f $${f%.rpm}-$*.rpm; \
			done && mv ./target/generate-rpm/*.rpm ./packaging/'

# ARM64 SLE RPM build rules
$(SLE_ARM64_TARGETS): arm64-%: .packaging dockerfiles-arm64
	@distro=$*; \
	echo "Building ARM64 $$distro SLE RPM packages"; \
	mkdir -p target/arm64-$$distro
	$(DOCKER_BUILDX) \
		$(LIBHIMMELBLAU_BUILD_ARG) \
		-t himmelblau-arm64-$*-build \
		-f images/Dockerfile.$*.arm64 .
	$(DOCKER) run --rm --security-opt label=disable --platform linux/arm64 \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/arm64-$*:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-arm64-$*-build
	$(DOCKER) run --rm --security-opt label=disable --platform linux/arm64 \
		-v $(CURDIR):/himmelblau \
		-v $(CURDIR)/target/arm64-$*:/himmelblau/target \
		$(LIBHIMMELBLAU_MOUNT) \
		himmelblau-arm64-$*-build /bin/sh -c \
			'for f in ./target/generate-rpm/*.rpm; do \
				mv $$f $${f%.rpm}-$*.rpm; \
			done && mv ./target/generate-rpm/*.rpm ./packaging/'

# Pretty/help colors (safe if your shell prints raw escapes; adjust or remove if you prefer plain)
HELP_COL := \033[36m
HELP_RST := \033[0m

help: ## Show this help
	@printf "Himmelblau Packaging Makefile\n\n"
	@printf "Usage:\n  make [target]\n\n"
	@printf "Common targets:\n"
	@awk 'BEGIN {FS = ":.*##"} \
	     /^[A-Za-z0-9_.-]+:.*##/ { \
	         printf "  %s%-18s%s %s\n", "$(HELP_COL)", $$1, "$(HELP_RST)", $$2 \
	     }' $(MAKEFILE_LIST)
	@printf "\nPer-distro build targets (build only that distro):\n"
	@for t in $(ALL_PACKAGE_TARGETS); do printf "  - %s\n" "make $$t"; done
	@printf "\nARM64 (aarch64) build targets:\n"
	@printf "  make arm64                  Build all ARM64 packages\n"
	@printf "  make deb-arm64              Build all DEB targets for ARM64\n"
	@printf "  make rpm-arm64              Build all RPM targets for ARM64\n"
	@printf "  make arm64-<distro>         Build a specific distro for ARM64\n"
	@printf "  Supported: %s\n" "$(ALL_ARM64_TARGETS)"
	@printf "\nDetected tools:\n  DOCKER: %s\n  NIX: %s\n" "$(DOCKER)" "$(NIX)"
	@printf "\nTips:\n"
	@printf "  • Running plain 'make' invokes the default 'all' target (auto-detects host distro).\n"
	@printf "  • You can install a development build of Himmelblau on the current host with 'make && sudo make install'\n"
	@printf "  • Built packages are written to ./packaging/\n"
	@printf "  • Build local orchestrator container: make orchestrator-container\n"
	@printf "    (override tag with ORCHESTRATOR_CONTAINER_IMAGE=<registry>/<repo>:<tag>)\n"
	@printf "  • To use local libhimmelblau: LIBHIMMELBLAU_LOCAL=/path/to/libhimmelblau make <target>\n"
	@printf "  • ARM64 DEB builds use cross-compilation (no QEMU needed).\n"
	@printf "  • ARM64 RPM builds use docker buildx with QEMU emulation. Setup:\n"
	@printf "      docker run --rm --privileged multiarch/qemu-user-static --reset -p yes\n\n"
	@printf "If you'd like a new distro added to the supported packages list, contact a maintainer. We're happy to help.\n"
