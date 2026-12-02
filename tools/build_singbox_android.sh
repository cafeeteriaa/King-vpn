#!/usr/bin/env bash
set -euo pipefail

SING_BOX_COMMIT="21ce047e1941eddc15f3bb99e77f99f3163a1f05"
SRC="${RUNNER_TEMP:-/tmp}/king-sing-box-src"
OUT="${RUNNER_TEMP:-/tmp}/king-native-libs"
GOMOBILE_VERSION="v0.1.12"
GOMOBILE_SRC="${RUNNER_TEMP:-/tmp}/king-gomobile-src"

git clone --filter=blob:none https://github.com/SagerNet/sing-box.git "$SRC"
git -C "$SRC" checkout "$SING_BOX_COMMIT"

python3 - "$SRC/cmd/internal/build_libbox/main.go" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
old_tags = 'sharedTags = append(sharedTags, "with_quic", "with_wireguard", "with_utls", "with_naive_outbound", "with_clash_api", "with_usbip", "with_openvpn", "with_openconnect", "badlinkname", "tfogo_checklinkname0")'
new_tags = 'sharedTags = append(sharedTags, "with_quic", "with_wireguard", "with_utls", "with_naive_outbound", "with_openconnect", "badlinkname", "tfogo_checklinkname0")'
if old_tags not in text:
    raise SystemExit("Pinned sing-box shared build tags changed")
text = text.replace(old_tags, new_tags, 1)
tailscale = 'sharedTags = append(sharedTags, "with_tailscale", "ts_omit_logtail", "ts_omit_ssh", "ts_omit_drive", "ts_omit_taildrop", "ts_omit_webclient", "ts_omit_doctor", "ts_omit_capture", "ts_omit_kube", "ts_omit_aws", "ts_omit_synology", "ts_omit_bird")'
if tailscale not in text:
    raise SystemExit("Pinned sing-box optional Tailscale tag list changed")
text = text.replace(tailscale, "", 1)
main_anchor = 'mainTags := append([]string{}, sharedTags...)'
if main_anchor not in text:
    raise SystemExit("Pinned sing-box Android main tag anchor changed")
text = text.replace(main_anchor, main_anchor + '\n\tmainTags = append(mainTags, "with_low_memory")', 1)
legacy = '''\t// Build legacy variant (SDK 21, no naive outbound)
\tlegacyTags := filterTags(sharedTags, "with_naive_outbound")
\t// legacyTags = append(legacyTags, memcTags...)
\tif debugEnabled {
\t\tlegacyTags = append(legacyTags, debugTags...)
\t}
\tbuildAndroidVariant(AndroidBuildConfig{
\t\tAndroidAPI: 21,
\t\tOutputName: "libbox-legacy.aar",
\t\tTags:       legacyTags,
\t}, bindTarget)'''
if legacy not in text:
    raise SystemExit("Pinned sing-box legacy AAR build block changed")
text = text.replace(legacy, '\t// KING: Android API 24+ only; the app minimum is 24.', 1)
path.write_text(text)
PY

test -n "${JAVA_HOME:-}"
test -n "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
test -n "${ANDROID_NDK_HOME:-}"
grep -q 'Pkg.Revision = 28.2.13676358' "$ANDROID_NDK_HOME/source.properties"
go install "github.com/sagernet/gomobile/cmd/gomobile@${GOMOBILE_VERSION}"
go install "github.com/sagernet/gomobile/cmd/gobind@${GOMOBILE_VERSION}"
export PATH="$(go env GOPATH)/bin:$PATH"
# Both libbox and Xray must resolve the generated gomobile bind runtime from
# the exact same pinned source tree, not independently resolved module-cache copies.
git clone --depth 1 --branch "${GOMOBILE_VERSION}" https://github.com/SagerNet/gomobile.git "${GOMOBILE_SRC}"
cd "$SRC"
go mod edit -require="github.com/sagernet/gomobile@${GOMOBILE_VERSION}"
go mod edit -replace="github.com/sagernet/gomobile=${GOMOBILE_SRC}"
go mod download
go list -f '{{.Dir}}' github.com/sagernet/gomobile/bind
go run ./cmd/internal/build_libbox -target=android -platform=android/arm64
mkdir -p "$OUT"
cp libbox.aar "$OUT/libbox.aar"
test -s "$OUT/libbox.aar"
sha256sum "$OUT/libbox.aar"
du -h "$OUT/libbox.aar"
