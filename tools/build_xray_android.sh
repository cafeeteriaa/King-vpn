#!/usr/bin/env bash
set -euo pipefail

XRAY_COMMIT="d0c6c4ae1b09c912070c8288bd0dbcc2e492ac29"
# This pinned native build is exercised independently by xray-native-build.yml.
GOMOBILE_VERSION="v0.1.12"
GO_VERSION="1.27.0"
export XRAY_COMMIT GOMOBILE_VERSION GO_VERSION
SRC="${RUNNER_TEMP:-/tmp}/king-xray-src"
OUT="${RUNNER_TEMP:-/tmp}/king-native-libs"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GOMOBILE_SRC="${RUNNER_TEMP:-/tmp}/king-gomobile-src"

test -n "${JAVA_HOME:-}"
test -n "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
test -n "${ANDROID_NDK_HOME:-}"
grep -q 'Pkg.Revision = 28.2.13676358' "${ANDROID_NDK_HOME}/source.properties"

rm -rf "${SRC}"
git clone --filter=blob:none https://github.com/2dust/AndroidLibXrayLite.git "${SRC}"
git -C "${SRC}" checkout "${XRAY_COMMIT}"
test "$(git -C "${SRC}" rev-parse HEAD)" = "${XRAY_COMMIT}"
cat > "${SRC}/king_protector_android.go" <<'GOEOF'
//go:build android

package libv2ray

import (
    "errors"
    "syscall"

    xinternet "github.com/xtls/xray-core/transport/internet"
)

// DialerController is implemented by Android's VpnService bridge.
type DialerController interface {
    ProtectFd(fd int) bool
}

func protectRawSocket(conn syscall.RawConn, controller DialerController) error {
    if controller == nil {
        return errors.New("nil Android socket protector")
    }
    var protectErr error
    if err := conn.Control(func(fd uintptr) {
        if !controller.ProtectFd(int(fd)) {
            protectErr = errors.New("Android VpnService.protect rejected socket")
        }
    }); err != nil {
        return err
    }
    return protectErr
}

// RegisterDialerController protects outbound Xray sockets before connect.
func RegisterDialerController(controller DialerController) error {
    return xinternet.RegisterDialerController(func(_network, _address string, conn syscall.RawConn) error {
        return protectRawSocket(conn, controller)
    })
}

// RegisterListenerController protects Xray listener sockets before bind.
func RegisterListenerController(controller DialerController) error {
    return xinternet.RegisterListenerController(func(_network, _address string, conn syscall.RawConn) error {
        return protectRawSocket(conn, controller)
    })
}
GOEOF
grep -q '^go 1.27$' "${SRC}/go.mod"
go version | grep -q "go${GO_VERSION}"
# Build a pinned gomobile fork with an isolated Xray Java/JNI package.
# The two Go runtimes cannot share go.Seq.class: each class loads a different
# native runtime. Relocate Xray's bridge instead of deleting either class.
if [[ ! -d "${GOMOBILE_SRC}/.git" ]]; then
  git clone --depth 1 --branch "${GOMOBILE_VERSION}" https://github.com/SagerNet/gomobile.git "${GOMOBILE_SRC}"
else
  git -C "${GOMOBILE_SRC}" fetch --depth 1 origin "refs/tags/${GOMOBILE_VERSION}:refs/tags/${GOMOBILE_VERSION}"
  git -C "${GOMOBILE_SRC}" checkout --detach "${GOMOBILE_VERSION}"
  git -C "${GOMOBILE_SRC}" reset --hard "${GOMOBILE_VERSION}"
  git -C "${GOMOBILE_SRC}" clean -fdx
fi
python3 "${ROOT}/tools/patch_gomobile_xray_package.py" "${GOMOBILE_SRC}" --package org.kingvpn.xray
(
  cd "${GOMOBILE_SRC}"
  go install ./cmd/gomobile ./cmd/gobind
)
export PATH="$(go env GOPATH)/bin:$PATH"
# gomobile bind expects this initialized toolchain directory; avoid gomobile init,
# which would replace the pinned gobind executable with an unpinned @latest build.
mkdir -p "$(go env GOPATH)/pkg/gomobile"

# gomobile's legacy build.Context resolves its Java support package through
# GOPATH as golang.org/x/mobile/bind/java, not the fork's module import path.
# Put the already-patched, pinned fork first in GOPATH so generated C/JNI
# support and Java Seq classes come from the same isolated source tree.
ORIGINAL_GOPATH="$(go env GOPATH)"
MOBILE_OVERLAY="${RUNNER_TEMP:-/tmp}/king-gomobile-gopath"
mkdir -p "${MOBILE_OVERLAY}/src/golang.org/x"
ln -sfn "${GOMOBILE_SRC}" "${MOBILE_OVERLAY}/src/golang.org/x/mobile"
export GOPATH="${MOBILE_OVERLAY}:${ORIGINAL_GOPATH}"
MOBILE_JAVA_SUPPORT="${MOBILE_OVERLAY}/src/golang.org/x/mobile/bind/java"
test -f "${MOBILE_JAVA_SUPPORT}/seq_android.c.support"
grep -q 'Java_org_kingvpn_xray_go_Seq_' "${MOBILE_JAVA_SUPPORT}/seq_android.c.support"
grep -q 'Java_org_kingvpn_xray_go_Seq_setContext' "${MOBILE_JAVA_SUPPORT}/context_android.c"
if grep -q 'Java_go_Seq_' "${MOBILE_JAVA_SUPPORT}/seq_android.c.support" "${MOBILE_JAVA_SUPPORT}/context_android.c"; then
  echo "ERROR: legacy gomobile JNI exports remain in the active Java support sources" >&2
  exit 1
fi
echo "OK: gomobile GOPATH import resolves to pinned relocated Xray support source"

cd "${SRC}"
# Resolve the fork's generated bind-runtime package from its exact pinned source.
go mod edit -require="github.com/sagernet/gomobile@${GOMOBILE_VERSION}"
go mod edit -replace="github.com/sagernet/gomobile=${GOMOBILE_SRC}"
go mod download
go list -f '{{.Dir}}' github.com/sagernet/gomobile/bind
mkdir -p "${OUT}"
gomobile bind -v \
  -javapkg=org.kingvpn.xray \
  -o "${OUT}/libv2ray.aar" \
  -target android/arm64 \
  -androidapi 24 \
  -trimpath \
  -ldflags='-s -w -buildid= -checklinkname=0' \
  ./
test -s "${OUT}/libv2ray.aar"
sha256sum "${OUT}/libv2ray.aar"
python3 - "${OUT}/libv2ray.aar" "${OUT}/xray-build-provenance.json" <<'PYEOF'
import hashlib
import json
import os
import pathlib
import subprocess
import sys

aar = pathlib.Path(sys.argv[1])
output = pathlib.Path(sys.argv[2])
ndk_properties = pathlib.Path(os.environ['ANDROID_NDK_HOME']) / 'source.properties'
ndk_revision = 'unknown'
for line in ndk_properties.read_text(encoding='utf-8').splitlines():
    if line.startswith('Pkg.Revision = '):
        ndk_revision = line.split('=', 1)[1].strip()
        break
if ndk_revision != '28.2.13676358':
    raise SystemExit('Pinned Android NDK revision mismatch during provenance generation')
record = {
    'artifact': aar.name,
    'artifact_size_bytes': aar.stat().st_size,
    'artifact_sha256': hashlib.sha256(aar.read_bytes()).hexdigest(),
    'xray_source_commit': os.environ['XRAY_COMMIT'],
    'gomobile_version': os.environ['GOMOBILE_VERSION'],
    'go_version': subprocess.check_output(['go', 'version'], text=True).strip(),
    'go_version_pin': os.environ['GO_VERSION'],
    'android_ndk_revision': ndk_revision,
    'target': 'android/arm64',
    'android_api': 24,
    'java_package': 'org.kingvpn.xray',
}
output.write_text(json.dumps(record, sort_keys=True, indent=2) + chr(10), encoding='utf-8')
PYEOF
du -h "${OUT}/libv2ray.aar"

# Build a pinned gomobile fork with an isolated Xray Java/JNI package.
# The two Go runtimes cannot share go.Seq.class: each class loads a different
# native runtime. Relocate Xray's bridge instead of deleting either class.
if [[ ! -d "${GOMOBILE_SRC}/.git" ]]; then
  git clone --depth 1 --branch "${GOMOBILE_VERSION}" https://github.com/SagerNet/gomobile.git "${GOMOBILE_SRC}"
else
  git -C "${GOMOBILE_SRC}" fetch --depth 1 origin "refs/tags/${GOMOBILE_VERSION}:refs/tags/${GOMOBILE_VERSION}"
  git -C "${GOMOBILE_SRC}" checkout --detach "${GOMOBILE_VERSION}"
  git -C "${GOMOBILE_SRC}" reset --hard "${GOMOBILE_VERSION}"
  git -C "${GOMOBILE_SRC}" clean -fdx
fi
python3 "${ROOT}/tools/patch_gomobile_xray_package.py" "${GOMOBILE_SRC}" --package org.kingvpn.xray
(
  cd "${GOMOBILE_SRC}"
  go install ./cmd/gomobile ./cmd/gobind
)
export PATH="$(go env GOPATH)/bin:$PATH"
# gomobile bind expects this initialized toolchain directory; avoid gomobile init,
# which would replace the pinned gobind executable with an unpinned @latest build.
mkdir -p "$(go env GOPATH)/pkg/gomobile"

# gomobile's legacy build.Context resolves its Java support package through
# GOPATH as golang.org/x/mobile/bind/java, not the fork's module import path.
# Put the already-patched, pinned fork first in GOPATH so generated C/JNI
# support and Java Seq classes come from the same isolated source tree.
ORIGINAL_GOPATH="$(go env GOPATH)"
MOBILE_OVERLAY="${RUNNER_TEMP:-/tmp}/king-gomobile-gopath"
mkdir -p "${MOBILE_OVERLAY}/src/golang.org/x"
ln -sfn "${GOMOBILE_SRC}" "${MOBILE_OVERLAY}/src/golang.org/x/mobile"
export GOPATH="${MOBILE_OVERLAY}:${ORIGINAL_GOPATH}"
MOBILE_JAVA_SUPPORT="${MOBILE_OVERLAY}/src/golang.org/x/mobile/bind/java"
test -f "${MOBILE_JAVA_SUPPORT}/seq_android.c.support"
grep -q 'Java_org_kingvpn_xray_go_Seq_' "${MOBILE_JAVA_SUPPORT}/seq_android.c.support"
grep -q 'Java_org_kingvpn_xray_go_Seq_setContext' "${MOBILE_JAVA_SUPPORT}/context_android.c"
if grep -q 'Java_go_Seq_' "${MOBILE_JAVA_SUPPORT}/seq_android.c.support" "${MOBILE_JAVA_SUPPORT}/context_android.c"; then
  echo "ERROR: legacy gomobile JNI exports remain in the active Java support sources" >&2
  exit 1
fi
echo "OK: gomobile GOPATH import resolves to pinned relocated Xray support source"

cd "${SRC}"
# Resolve the fork's generated bind-runtime package from its exact pinned source.
go mod edit -require="github.com/sagernet/gomobile@${GOMOBILE_VERSION}"
go mod edit -replace="github.com/sagernet/gomobile=${GOMOBILE_SRC}"
go mod download
go list -f '{{.Dir}}' github.com/sagernet/gomobile/bind
mkdir -p "${OUT}"
gomobile bind -v \
  -javapkg=org.kingvpn.xray \
  -o "${OUT}/libv2ray.aar" \
  -target android/arm64 \
  -androidapi 24 \
  -trimpath \
  -ldflags='-s -w -buildid= -checklinkname=0' \
  ./
test -s "${OUT}/libv2ray.aar"
sha256sum "${OUT}/libv2ray.aar"
du -h "${OUT}/libv2ray.aar"
