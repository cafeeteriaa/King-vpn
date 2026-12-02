# Third-party notices

## sing-box core
- Source: https://github.com/SagerNet/sing-box
- Pinned source commit: 21ce047e1941eddc15f3bb99e77f99f3163a1f05
- License: GPL-3.0-or-later with the additional name/association clause reproduced in `third_party/licenses/SING-BOX-LICENSE.txt`.
- Build script: `tools/build_singbox_android.sh`; builds arm64 from source and retains QUIC, WireGuard, uTLS, Naive outbound and OpenConnect.
- Distribution note: provide the complete corresponding source and build/installation scripts to recipients of every binary distribution as required by the applicable license. Do not market KING VPN as affiliated with the upstream project or use its name as a product brand.

## AmneziaWG
- Source: https://github.com/amnezia-vpn/amneziawg-android
- Pinned source commit: ff15093bf3856fea0947923474870b86efb682f0
- License: Apache-2.0 (full text in `third_party/licenses/APACHE-2.0.txt`); only the userspace `libwg-go.so` runtime is built and packaged.

## Leaf
- Source: https://github.com/eycorsican/leaf
- Pinned source commit: 0a8ad5d695fdb6dea9746b468865c03e2b92f1fe
- License: Apache-2.0 (full text in `third_party/licenses/APACHE-2.0.txt`); KING's build adds an FFI entry point for shared-TUN descriptor injection and runtime-state reporting.
