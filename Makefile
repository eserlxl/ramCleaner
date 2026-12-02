# SPDX-License-Identifier: GPL-3.0-or-later
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
LIBDIR ?= $(PREFIX)/lib/ramcleaner
# systemd searches $XDG_DATA_HOME/systemd/user for a per-user install, not ~/.local/lib.
USERUNITDIR ?= $(if $(filter $(HOME)/.local,$(patsubst %/,%,$(PREFIX))),$(or $(XDG_DATA_HOME),$(HOME)/.local/share)/systemd/user,$(PREFIX)/lib/systemd/user)
DESTDIR ?=

PY_FILES := $(wildcard ramcleaner/*.py)
# ramcleaner check looks for shared data two directories above LIBDIR.
split_prefix = ! test "$$DESTDIR$$PREFIX" -ef "$$DESTDIR$$LIBDIR/../.."
check_libdir = python3 -c 'import os, sys; exp = os.path.normpath(os.path.join(sys.argv[1], "..", "lib", "ramcleaner")); act = os.path.normpath(sys.argv[2]); sys.exit(0 if act == exp else f"Error: LIBDIR ({act}) must be {exp} relative to BINDIR ({sys.argv[1]})")' "$$BINDIR" "$$LIBDIR"
# A trailing slash would make test -L follow a directory symlink.
staged_libdir = $$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]))' "$$DESTDIR$$LIBDIR")

.PHONY: install uninstall test check-package lint

# Pass paths through the environment so the shell preserves literal characters in them.
install uninstall: export DESTDIR := $(DESTDIR)
install uninstall: export PREFIX := $(PREFIX)
install uninstall: export BINDIR := $(BINDIR)
install uninstall: export LIBDIR := $(LIBDIR)
install uninstall: export USERUNITDIR := $(USERUNITDIR)

install:
	@python3 -c 'import os, sys; name = next((n for n in ("BINDIR", "PREFIX", "LIBDIR", "USERUNITDIR") if not os.path.isabs(os.environ[n])), None); hint = " (systemd ExecStart)" if name == "BINDIR" else ""; sys.exit(f"Error: {name} ({os.environ[name]}) must be an absolute path{hint}" if name else 0)'
	@python3 -c 'import sys; b = sys.argv[1]; bad = any(c.isspace() or c in "\"\x27\\%" or ord(c) < 32 or ord(c) == 127 for c in b); sys.exit(f"Error: BINDIR ({b}) must not contain whitespace, quotes, backslash, % or control characters (systemd ExecStart)" if bad else 0)' "$$BINDIR"
	@$(check_libdir)
	@set -e; \
	libdir=$(staged_libdir); \
	for dir in "$$libdir" "$$libdir/ramcleaner"; do \
		if test -L "$$dir"; then \
			printf 'Error: refusing to install through symlink %s\n' "$$dir" >&2; \
			exit 1; \
		fi; \
	done
	install -d "$$DESTDIR$$BINDIR" "$$DESTDIR$$LIBDIR/ramcleaner" "$$DESTDIR$$USERUNITDIR" "$$DESTDIR$$PREFIX/share/ramcleaner"
	install -m 644 $(PY_FILES) "$$DESTDIR$$LIBDIR/ramcleaner/"
	install -m 644 config.example.toml "$$DESTDIR$$PREFIX/share/ramcleaner/config.example.toml"
	if $(split_prefix); then \
		install -m 644 config.example.toml "$$DESTDIR$$LIBDIR/config.example.toml"; \
	fi
	install -m 755 bin/ramcleaner "$$DESTDIR$$BINDIR/ramcleaner"
	set -e; \
	unit="$$DESTDIR$$USERUNITDIR/ramcleaner-watch.service"; \
	tmp=$$(umask 077 && mktemp -- "$$unit.XXXXXX"); \
	trap 'rm -f -- "$$tmp"' EXIT; \
	python3 -c 'import pathlib, sys; src, dst, bindir = sys.argv[1:]; pathlib.Path(dst).write_text(pathlib.Path(src).read_text(encoding="utf-8").replace("@BINDIR@", bindir), encoding="utf-8")' systemd/ramcleaner-watch.service "$$tmp" "$$BINDIR"; \
	chmod 644 "$$tmp"; \
	mv -fT -- "$$tmp" "$$unit"
	install -m 644 systemd/ramcleaner-watch.timer "$$DESTDIR$$USERUNITDIR/ramcleaner-watch.timer"

uninstall:
	@python3 -c 'import os, sys; name = next((n for n in ("BINDIR", "PREFIX", "LIBDIR", "USERUNITDIR") if not os.path.isabs(os.environ[n])), None); hint = " (systemd ExecStart)" if name == "BINDIR" else ""; sys.exit(f"Error: {name} ({os.environ[name]}) must be an absolute path{hint}" if name else 0)'
	@$(check_libdir)
	set -e; \
	libdir=$(staged_libdir); \
	pkgdir="$$libdir/ramcleaner"; \
	if test -L "$$libdir"; then \
		rm -f -- "$$libdir"; \
	elif test -L "$$pkgdir"; then \
		rm -f -- "$$pkgdir"; \
	else \
		rm -f -- $(patsubst %,"$$libdir/%",$(PY_FILES)); \
		rm -rf -- "$$pkgdir/__pycache__"; \
	fi; \
	rm -f "$$DESTDIR$$BINDIR/ramcleaner"; \
	rm -f "$$DESTDIR$$USERUNITDIR/ramcleaner-watch.service" "$$DESTDIR$$USERUNITDIR/ramcleaner-watch.timer"; \
	rm -f "$$DESTDIR$$PREFIX/share/ramcleaner/config.example.toml"; \
	if test -d "$$libdir"; then \
		if $(split_prefix); then rm -f -- "$$libdir/config.example.toml"; fi; \
		rmdir -- "$$pkgdir" "$$libdir" 2>/dev/null || true; \
	fi
	-rmdir "$$DESTDIR$$PREFIX/share/ramcleaner"

test:
	python3 -B -m unittest discover -s tests

# Hermetic suite for makepkg check(): the whole suite needs no git, network, root, home or live system state.
# HOME=/nonexistent makes any home write fail instead of landing in the builder's home.
check-package:
	env -i PATH="$$PATH" HOME=/nonexistent LC_ALL=C python3 -B -m unittest discover -s tests

lint:
	ruff check --target-version py311 ramcleaner tests bin/ramcleaner
