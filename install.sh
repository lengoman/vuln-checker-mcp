#!/usr/bin/env sh
set -eu

BIN_NAME="vuln-checker-mcp"
REPO="${REPO:-lengoman/vuln-checker-mcp}"
REF="${REF:-main}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"
FORCE_REMOTE=0

usage() {
	cat <<EOF
Install ${BIN_NAME} from a local checkout or from GitHub (${REPO}).

Usage:
  ./install.sh [options]
  curl -fsSL https://raw.githubusercontent.com/${REPO}/${REF}/install.sh | sh
  curl -fsSL https://raw.githubusercontent.com/${REPO}/${REF}/install.sh | sh -s -- [options]

Options:
  -d, --dir <path>         Install directory (default: \$HOME/.local/bin)
  -r, --ref <branch|tag>   Git branch or tag when installing from GitHub (default: main)
      --remote             Force downloading from GitHub even inside a local checkout
  -h, --help               Show this help message and exit

Environment variables:
  INSTALL_DIR              Same as --dir
  REPO                     GitHub repository owner/name (default: lengoman/vuln-checker-mcp)
  REF                      Same as --ref
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		-d|--dir)
			if [ "$#" -lt 2 ]; then
				echo "Error: $1 requires a directory path" >&2
				exit 1
			fi
			INSTALL_DIR="$2"
			shift 2
			;;
		-r|--ref)
			if [ "$#" -lt 2 ]; then
				echo "Error: $1 requires a branch or tag" >&2
				exit 1
			fi
			REF="$2"
			shift 2
			;;
		--remote)
			FORCE_REMOTE=1
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			echo "Error: unknown option: $1" >&2
			usage >&2
			exit 1
			;;
	esac
done

if ! command -v go >/dev/null 2>&1; then
	echo "Error: 'go' is required but was not found on PATH." >&2
	echo "Install Go from https://go.dev/dl/ and re-run this script." >&2
	exit 1
fi

mkdir -p "$INSTALL_DIR"
DEST="${INSTALL_DIR}/${BIN_NAME}"

TMP_DIR=""
cleanup() {
	if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
		rm -rf "$TMP_DIR"
	fi
}
trap cleanup EXIT INT TERM

is_local_checkout() {
	[ "$FORCE_REMOTE" -eq 0 ] &&
		[ -f "./go.mod" ] &&
		[ -f "./main.go" ] &&
		grep -q "^module ${BIN_NAME}$" "./go.mod"
}

if is_local_checkout; then
	echo "Building ${BIN_NAME} from local checkout..."
	go build -trimpath -o "$DEST" .
else
	TMP_DIR="$(mktemp -d)"
	SRC_DIR=""
	if command -v curl >/dev/null 2>&1 && command -v tar >/dev/null 2>&1; then
		TARBALL="${TMP_DIR}/src.tar.gz"
		ARCHIVE_URL="https://github.com/${REPO}/archive/${REF}.tar.gz"
		echo "Downloading ${ARCHIVE_URL}..."
		curl -fsSL "$ARCHIVE_URL" -o "$TARBALL"
		tar -xzf "$TARBALL" -C "$TMP_DIR"
		for candidate in "${TMP_DIR}"/*; do
			if [ -d "$candidate" ] && [ -f "${candidate}/go.mod" ]; then
				SRC_DIR="$candidate"
				break
			fi
		done
	elif command -v git >/dev/null 2>&1; then
		SRC_DIR="${TMP_DIR}/repo"
		echo "Cloning https://github.com/${REPO}.git (${REF})..."
		git clone --depth 1 --branch "$REF" "https://github.com/${REPO}.git" "$SRC_DIR"
	else
		echo "Error: either 'curl' + 'tar' or 'git' is required to download ${REPO}." >&2
		exit 1
	fi

	if [ -z "$SRC_DIR" ] || [ ! -f "${SRC_DIR}/go.mod" ]; then
		echo "Error: could not locate Go module source after downloading ${REPO}." >&2
		exit 1
	fi

	echo "Building ${BIN_NAME}..."
	(cd "$SRC_DIR" && go build -trimpath -o "$DEST" .)
fi

chmod 755 "$DEST"
echo "Installed ${BIN_NAME} to ${DEST}"

case ":${PATH}:" in
	*":${INSTALL_DIR}:"*)
		;;
	*)
		echo ""
		echo "Note: ${INSTALL_DIR} is not on your PATH."
		echo "Add it with:"
		echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
		;;
esac

cat <<EOF

MCP client configuration (stdio):
{
  "mcpServers": {
    "vuln-checker": {
      "command": "${DEST}",
      "args": ["--transport", "stdio"],
      "env": {
        "NVD_API_KEY": "",
        "GITHUB_TOKEN": ""
      }
    }
  }
}
EOF
