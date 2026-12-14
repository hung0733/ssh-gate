#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_NAME="sshgate-android-builder"
GRADLE_TASK="${1:-assembleDebug}"

echo "Building Android SDK Docker builder image (${IMAGE_NAME})..."
docker build -f "${SCRIPT_DIR}/Dockerfile.builder" -t "${IMAGE_NAME}" "${SCRIPT_DIR}"

DOCKER_ENV_ARGS=()

if [ "${GRADLE_TASK}" = "assembleRelease" ]; then
  KEYSTORE_DIR="${SCRIPT_DIR}/.keystore"
  KEYSTORE_FILE="${KEYSTORE_DIR}/release.jks"
  KEYSTORE_ENV="${KEYSTORE_DIR}/keystore.env"

  mkdir -p "${KEYSTORE_DIR}"
  chmod 700 "${KEYSTORE_DIR}"

  if [ ! -f "${KEYSTORE_FILE}" ] || [ ! -f "${KEYSTORE_ENV}" ]; then
    echo "Generating persistent release keystore in ${KEYSTORE_DIR}..."
    rm -f "${KEYSTORE_FILE}" "${KEYSTORE_ENV}"
    GEN_PASS="$(openssl rand -hex 16)"
    cat > "${KEYSTORE_ENV}" <<EOF
KEYSTORE_PASSWORD=${GEN_PASS}
KEY_ALIAS=sshgate
KEY_PASSWORD=${GEN_PASS}
EOF
    chmod 600 "${KEYSTORE_ENV}"

    docker run --rm \
      -v "${SCRIPT_DIR}:/workspace" \
      "${IMAGE_NAME}" \
      keytool -genkeypair -v \
        -keystore /workspace/.keystore/release.jks \
        -alias sshgate \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -storepass "${GEN_PASS}" \
        -keypass "${GEN_PASS}" \
        -dname "CN=SSHGate,O=SSHGate,C=HK"
  fi

  # shellcheck disable=SC1090
  source "${KEYSTORE_ENV}"
  DOCKER_ENV_ARGS+=(
    -e "KEYSTORE_PATH=/workspace/.keystore/release.jks"
    -e "KEYSTORE_PASSWORD=${KEYSTORE_PASSWORD}"
    -e "KEY_ALIAS=${KEY_ALIAS}"
    -e "KEY_PASSWORD=${KEY_PASSWORD}"
  )
fi

echo "Compiling Android APK (gradle ${GRADLE_TASK} --no-daemon)..."
docker run --rm \
  "${DOCKER_ENV_ARGS[@]}" \
  -v "${SCRIPT_DIR}:/workspace" \
  -v sshgate-gradle-cache:/root/.gradle \
  "${IMAGE_NAME}" \
  gradle "${GRADLE_TASK}" --no-daemon

if [ "${GRADLE_TASK}" = "assembleDebug" ]; then
  APK_PATH="${SCRIPT_DIR}/app/build/outputs/apk/debug/app-debug.apk"
  if [ -f "${APK_PATH}" ]; then
    echo "APK built successfully: ${APK_PATH}"
    ls -lh "${APK_PATH}"
  fi
elif [ "${GRADLE_TASK}" = "assembleRelease" ]; then
  APK_PATH="${SCRIPT_DIR}/app/build/outputs/apk/release/app-release.apk"
  if [ -f "${APK_PATH}" ]; then
    echo "Verifying APK signature with apksigner..."
    docker run --rm \
      -v "${SCRIPT_DIR}:/workspace" \
      "${IMAGE_NAME}" \
      /opt/android-sdk/build-tools/34.0.0/apksigner verify --print-certs /workspace/app/build/outputs/apk/release/app-release.apk
    echo "Release APK built successfully: ${APK_PATH}"
    ls -lh "${APK_PATH}"
  fi
fi
