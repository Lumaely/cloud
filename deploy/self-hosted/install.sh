#!/bin/sh
# Lumaely self-hosted installer: sets up ~/lumaely and the `lumaely` command.
# Run: curl -fsSL https://lumaely.github.io/cloud/install.sh | sh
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

	# /usr/local/bin when writable, else ~/.local/bin: no sudo prompt.
	bin="${LUMAELY_BIN:-/usr/local/bin}"
	[ -w "$bin" ] || bin="$HOME/.local/bin"
	mkdir -p "$bin"
	fetch lumaely "$bin/lumaely"
	chmod 755 "$bin/lumaely"

	# update pulls the current image (or keeps a local one) and waits until the server is up.
	started=1
	LUMAELY_HOME="$LUMAELY_HOME" LUMAELY_INSTALLING=1 "$bin/lumaely" update || started=""

	lan=$(sed -n 's/^LAN_ADDRESS=//p' "$LUMAELY_HOME/.env")
	[ -n "$lan" ] || echo "Could not find this computer's network address. Add it to LAN_ADDRESS in $LUMAELY_HOME/.env, then run: lumaely start"
	case ":$PATH:" in
	*":$bin:"*) ;;
	*)
		# A new terminal window reads the rc file; ~/.profile is read only at login.
		next="open a new terminal window"
		case "${SHELL:-}:$(uname -s)" in
		*/zsh:*) profile="$HOME/.zshrc" ;;
		# macOS Terminal starts login bash: a new .bash_profile would hide an existing .profile.
		*/bash:Darwin)
			profile="$HOME/.profile"
			[ ! -f "$HOME/.bash_profile" ] || profile="$HOME/.bash_profile"
			;;
		*/bash:*) profile="$HOME/.bashrc" ;;
		*)
			profile="$HOME/.profile"
			next="log out and log in again"
			;;
		esac
		echo "To type lumaely without its full path, add $bin to your PATH with this command:"
		printf '%s\n' "echo 'export PATH=\"$bin:\$PATH\"' >> \"$profile\""
		echo "Then $next. Until then, type $bin/lumaely."
		;;
	esac
	echo "Keep $LUMAELY_HOME/.env safe: your data needs these passwords."
	[ -z "$started" ] || return 0
	{
		if LUMAELY_HOME="$LUMAELY_HOME" "$bin/lumaely" ports 2>/dev/null | grep -q '^Fix:'; then
			echo "Almost done: Lumaely is installed but a port is busy. Your files are in place: no need to install again."
			echo "Run: $bin/lumaely ports --fix"
		else
			echo "Install failed: the server did not start (see the lumaely: lines above). Your files are in place: no need to install again."
			echo "Fix it, then run: $bin/lumaely start"
		fi
	} >&2
	exit 1
}

main "$@" </dev/null
