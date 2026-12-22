#!/bin/sh
# Lumaely self-hosted installer: sets up ~/lumaely and the `lumaely` command.
# Re-running it updates the files and keeps your secrets and data.
set -eu

LUMAELY_HOME="${LUMAELY_HOME:-$HOME/lumaely}"
# Local checkout folder instead of GitHub, for testing the installer.
LUMAELY_SOURCE="${LUMAELY_SOURCE:-https://raw.githubusercontent.com/Lumaely/cloud/main/deploy/self-hosted}"

die() { printf 'Install failed: %s\n' "$1" >&2; exit 1; }

fetch() {
	case "$LUMAELY_SOURCE" in
	http*) curl -fsSL "$LUMAELY_SOURCE/$1" -o "$2.tmp" ;;
	*) cp "$LUMAELY_SOURCE/$1" "$2.tmp" ;;
	esac
	mv "$2.tmp" "$2"
}

secret() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }

lan_address() {
	case "$(uname -s)" in
	Darwin) ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true ;;
	*) ip route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}' ;;
	esac
}

# Body in a function: a cut-off `curl | sh` download runs nothing.
main() {
	command -v docker >/dev/null 2>&1 || die "Docker is not installed. Get it at https://docs.docker.com/get-docker/ and run this again."
	docker info >/dev/null 2>&1 || die "Docker is installed but not running, or this user cannot use it. Start Docker, or add this user to the docker group (on Linux: sudo usermod -aG docker \"$(id -un)\", then log in again), and run this again."

	mkdir -p "$LUMAELY_HOME"
	fetch compose.yml "$LUMAELY_HOME/compose.yml"

	if [ ! -f "$LUMAELY_HOME/.env" ]; then
		(
			umask 077
			printf '%s\n' \
				"SERVER_SECRET=$(secret)" \
				"DB_PASSWORD=$(secret)" \
				"MINIO_ROOT_USER=$(secret)" \
				"MINIO_ROOT_PASSWORD=$(secret)" \
				"PUBLIC_URL=" \
				"LAN_ADDRESS=$(lan_address)" >"$LUMAELY_HOME/.env"
		)
	fi

	# Default: /usr/local/bin when writable, else ~/.local/bin, so no sudo prompt.
	if [ -n "${LUMAELY_BIN:-}" ]; then
		bin=$LUMAELY_BIN
		if ! mkdir -p "$bin" 2>/dev/null || [ ! -w "$bin" ]; then
			bin=$(pwd)
			# From the home folder, "lumaely" is already the data folder.
			[ ! -d "$bin/lumaely" ] || bin="$bin/lumaely"
			echo "Error: cannot write to LUMAELY_BIN ($LUMAELY_BIN). Installing the lumaely command in $bin instead." >&2
		fi
	elif [ -w /usr/local/bin ]; then
		bin=/usr/local/bin
	else
		bin="$HOME/.local/bin"
	fi
	mkdir -p "$bin"
	fetch lumaely "$bin/lumaely"
	chmod 755 "$bin/lumaely"

	# update pulls the current image; start alone would reuse a stale local one.
	LUMAELY_HOME="$LUMAELY_HOME" "$bin/lumaely" update || LUMAELY_HOME="$LUMAELY_HOME" "$bin/lumaely" start

	lan=$(sed -n 's/^LAN_ADDRESS=//p' "$LUMAELY_HOME/.env")
	[ -n "$lan" ] || echo "Could not find this computer's network address. Add it to LAN_ADDRESS in $LUMAELY_HOME/.env, then run: lumaely start"
	case ":$PATH:" in
	*":$bin:"*) ;;
	*) echo "Add $bin to your PATH to type lumaely directly, e.g.: echo 'export PATH=\"$bin:\$PATH\"' >> ~/.profile" ;;
	esac
	echo "Keep $LUMAELY_HOME/.env safe: your data needs these passwords."
}

main "$@" </dev/null
