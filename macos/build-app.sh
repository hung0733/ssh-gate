#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_NAME="SSHGate"
APP_BUNDLE="${SCRIPT_DIR}/dist/${APP_NAME}.app"
INSTALL_MODE="${1:-}"

cd "${SCRIPT_DIR}"
echo "Building ${APP_NAME} (release)..."
swift build -c release

BIN_DIR="$(swift build -c release --show-bin-path)"
BIN_PATH="${BIN_DIR}/SshGateMac"
RES_BUNDLE="${BIN_DIR}/SshGateMac_SshGateMac.bundle"

if [ ! -x "${BIN_PATH}" ]; then
  echo "ERROR: built binary not found at ${BIN_PATH}" >&2
  exit 1
fi

rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

cp "${BIN_PATH}" "${APP_BUNDLE}/Contents/MacOS/SshGateMac"
if [ -d "${RES_BUNDLE}" ]; then
  cp -R "${RES_BUNDLE}" "${APP_BUNDLE}/Contents/Resources/"
fi

cat > "${APP_BUNDLE}/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_TW</string>
  <key>CFBundleExecutable</key>
  <string>SshGateMac</string>
  <key>CFBundleIdentifier</key>
  <string>com.sshgate.macos</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>SSH Gate</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSUserNotificationAlertStyle</key>
  <string>alert</string>
</dict>
</plist>
EOF

echo "Ad-hoc code signing ${APP_BUNDLE}..."
codesign --force --deep --sign - "${APP_BUNDLE}"

echo "Built: ${APP_BUNDLE}"

if [ "${INSTALL_MODE}" = "--install" ]; then
  DEST_APP="/Applications/${APP_NAME}.app"
  PLIST_DIR="${HOME}/Library/LaunchAgents"
  PLIST_PATH="${PLIST_DIR}/com.sshgate.macos.plist"

  echo "Installing to ${DEST_APP}..."
  rm -rf "${DEST_APP}"
  cp -R "${APP_BUNDLE}" "${DEST_APP}"

  mkdir -p "${PLIST_DIR}"
  cat > "${PLIST_PATH}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.sshgate.macos</string>
  <key>ProgramArguments</key>
  <array>
    <string>${DEST_APP}/Contents/MacOS/SshGateMac</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF

  launchctl bootout "gui/$(id -u)" "${PLIST_PATH}" 2>/dev/null || true
  launchctl bootstrap "gui/$(id -u)" "${PLIST_PATH}"
  echo "Installed and started background agent (${PLIST_PATH})."
else
  echo "To install to /Applications and enable background auto-start on login:"
  echo "  ./build-app.sh --install"
fi
