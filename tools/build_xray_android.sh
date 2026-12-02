#!/usr/bin/env bash
set -euo pipefail

XRAY_COMMIT="d0c6c4ae1b09c912070c8288bd0dbcc2e492ac29"
GOMOBILE_VERSION="v0.1.12"
SRC="${RUNNER_TEMP:-/tmp}/king-xray-src"
OUT="${RUNNER_TEMP:-/tmp}/king-native-libs"
GOMOBILE_SRC="${RUNNER_TEMP:-/tmp}/king-gomobile-src"

test -n "${JAVA_HOME:-}"
test -n "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
test -n "${ANDROID_NDK_HOME:-}"
grep -q 'Pkg.Revision = 28.2.13676358' "${ANDROID_NDK_HOME}/source.properties"

rm -rf "${SRC}"
git clone --filter=blob:none https://github.com/2dust/AndroidLibXrayLite.git "${SRC}"
git -C "${SRC}" checkout "${XRAY_COMMIT}"
test "$(git -C "${SRC}" rev-parse HEAD)" = "${XRAY_COMMIT}"
grep -q '^go 1.27$' "${SRC}/go.mod"

# Use the same gomobile generator as libbox so both AARs ship one compatible
# go.Seq bridge implementation. Xray source/API remains pinned to v26.9.9.
go install "github.com/sagernet/gomobile/cmd/gomobile@${GOMOBILE_VERSION}"
go install "github.com/sagernet/gomobile/cmd/gobind@${GOMOBILE_VERSION}"
export PATH="$(go env GOPATH)/bin:$PATH"
# gomobile bind expects this initialized toolchain directory; avoid gomobile init,
# which would replace the pinned gobind executable with an unpinned @latest build.
mkdir -p "$(go env GOPATH)/pkg/gomobile"
if [[ ! -d "${GOMOBILE_SRC}/.git" ]]; then
  git clone --depth 1 --branch "${GOMOBILE_VERSION}" https://github.com/SagerNet/gomobile.git "${GOMOBILE_SRC}"
else
  test "$(git -C "${GOMOBILE_SRC}" describe --tags --exact-match HEAD)" = "${GOMOBILE_VERSION}"
fi
cd "${SRC}"
# Resolve the fork's generated bind-runtime package from its exact pinned source.
go mod edit -require="github.com/sagernet/gomobile@${GOMOBILE_VERSION}"
go mod edit -replace="github.com/sagernet/gomobile=${GOMOBILE_SRC}"
go mod download
go list -f '{{.Dir}}' github.com/sagernet/gomobile/bind
mkdir -p "${OUT}"
gomobile bind -v \
  -o "${OUT}/libv2ray.aar" \
  -target android/arm64 \
  -androidapi 24 \
  -trimpath \
  -ldflags='-s -w -buildid= -checklinkname=0' \
  ./
test -s "${OUT}/libv2ray.aar"
sha256sum "${OUT}/libv2ray.aar"
du -h "${OUT}/libv2ray.aar"
