#!/usr/bin/env bash
set -euo pipefail

LEAF_COMMIT="0a8ad5d695fdb6dea9746b468865c03e2b92f1fe"
SRC="${RUNNER_TEMP:-/tmp}/king-leaf-src"
OUT="${RUNNER_TEMP:-/tmp}/king-native-libs"

git clone --filter=blob:none https://github.com/eycorsican/leaf.git "$SRC"
git -C "$SRC" checkout "$LEAF_COMMIT"

python3 - "$SRC/leaf-ffi/Cargo.toml" "$SRC/leaf-ffi/src/lib.rs" <<'PY'
import pathlib, sys
cargo = pathlib.Path(sys.argv[1])
ffi = pathlib.Path(sys.argv[2])
manifest = cargo.read_text()
anchor = 'futures = "0.3"'
if anchor not in manifest:
    raise SystemExit("Pinned Leaf FFI dependency anchor changed")
if 'protobuf = "3.6"' not in manifest:
    manifest = manifest.replace(anchor, anchor + '\nprotobuf = "3.6"\nlibc = "0.2"', 1)
if 'jni = "0.21"' not in manifest:
    manifest = manifest.replace('libc = "0.2"', 'libc = "0.2"\njni = "0.21"', 1)
cargo.write_text(manifest)

source = ffi.read_text()
if 'use protobuf::Message;' not in source:
    source = source.replace('use std::{ffi::CStr, os::raw::c_char};',
                            'use std::{ffi::CStr, os::raw::c_char};\nuse protobuf::Message;', 1)
if 'use jni::{JNIEnv, JavaVM};' not in source:
    source = source.replace('use protobuf::Message;',
                            'use protobuf::Message;\nuse jni::objects::{JClass, JString};\nuse jni::sys::JNI_VERSION_1_6;\nuse jni::{JNIEnv, JavaVM};', 1)
marker = '#[no_mangle]\npub extern "C" fn leaf_reload(rt_id: u16) -> i32 {'
if marker not in source:
    raise SystemExit("Pinned Leaf FFI reload marker changed")
addition = r'''
/// Register JavaVM and the Android VpnService socket-protection callback.
#[no_mangle]
pub unsafe extern "C" fn leaf_set_jvm(vm: *mut jni::sys::JavaVM) {
    if vm.is_null() { return; }
    if let Ok(vm) = unsafe { JavaVM::from_raw(vm) } {
        leaf::mobile::callback::android::set_jvm(vm);
    }
}

#[no_mangle]
pub unsafe extern "C" fn leaf_unset_jvm() {
    leaf::mobile::callback::android::unset_jvm();
}

#[no_mangle]
pub unsafe extern "C" fn leaf_set_protect_socket_callback(
    env_raw: *mut jni::sys::JNIEnv,
    callback_class: jni::sys::jclass,
    method_name: jni::sys::jstring,
) {
    if env_raw.is_null() || callback_class.is_null() || method_name.is_null() { return; }
    let Ok(mut env) = (unsafe { JNIEnv::from_raw(env_raw) }) else { return; };
    let class = unsafe { JClass::from_raw(callback_class) };
    let name = unsafe { JString::from_raw(method_name) };
    let Ok(name) = env.get_string(&name) else { return; };
    let name: String = name.into();
    let Ok(class_global) = env.new_global_ref(class) else { return; };
    leaf::mobile::callback::android::set_protect_socket_callback(class_global, name);
}

#[no_mangle]
pub unsafe extern "C" fn leaf_unset_protect_socket_callback() {
    leaf::mobile::callback::android::unset_protect_socket_callback();
}

/// Starts Leaf with a duplicated, KING-owned Android TUN descriptor.
/// The caller retains tun_fd; the Leaf runtime owns only libc::dup(tun_fd).
#[no_mangle]
pub unsafe extern "C" fn leaf_run_with_config_string_and_tun_fd(
    rt_id: u16,
    config: *const c_char,
    tun_fd: i32,
) -> i32 {
    if tun_fd < 0 {
        return ERR_IO;
    }
    let config_text = match unsafe { CStr::from_ptr(config).to_str() } {
        Ok(value) => value,
        Err(_) => return ERR_CONFIG_PATH,
    };
    let mut parsed = match leaf::config::from_string(config_text) {
        Ok(value) => value,
        Err(error) => return to_errno(leaf::Error::Config(error)),
    };

    let tun_indices: Vec<usize> = parsed.inbounds.iter().enumerate()
        .filter_map(|(index, inbound)| if inbound.protocol == "tun" { Some(index) } else { None })
        .collect();
    if tun_indices.len() > 1 {
        return ERR_CONFIG;
    }

    let mut settings = if let Some(index) = tun_indices.first() {
        match leaf::config::TunInboundSettings::parse_from_bytes(&parsed.inbounds[*index].settings) {
            Ok(value) => value,
            Err(_) => return ERR_CONFIG,
        }
    } else {
        leaf::config::TunInboundSettings::new()
    };

    let owned_fd = unsafe { libc::dup(tun_fd) };
    if owned_fd < 0 {
        return ERR_IO;
    }
    settings.fd = owned_fd;
    settings.mtu = 1500;
    let settings_bytes = match settings.write_to_bytes() {
        Ok(value) => value,
        Err(_) => {
            unsafe { libc::close(owned_fd); }
            return ERR_CONFIG;
        }
    };

    if let Some(index) = tun_indices.first() {
        parsed.inbounds[*index].settings = settings_bytes;
    } else {
        let mut inbound = leaf::config::Inbound::new();
        inbound.tag = "king-tun".to_string();
        inbound.protocol = "tun".to_string();
        inbound.settings = settings_bytes;
        parsed.inbounds.push(inbound);
    }

    let options = leaf::StartOptions {
        config: leaf::Config::Internal(parsed),
        #[cfg(feature = "auto-reload")]
        auto_reload: false,
        runtime_opt: leaf::RuntimeOption::SingleThread,
    };
    if let Err(error) = leaf::start(rt_id, options) {
        // The TUN constructor owns the duplicated descriptor once it is handed
        // to the runtime; do not close it here and risk closing a recycled fd.
        return to_errno(error);
    }
    ERR_OK
}

/// Reports whether the runtime manager has completed Leaf startup.
#[no_mangle]
pub extern "C" fn leaf_is_running(rt_id: u16) -> bool {
    leaf::is_running(rt_id)
}

'''
source = source.replace(marker, addition + marker, 1)
ffi.write_text(source)
PY

rustup target add aarch64-linux-android
cargo install cbindgen --version 0.29.2 --locked
cd "$SRC"
NDK_HOME="${NDK_HOME:?NDK_HOME must be set by Android SDK setup}" ./scripts/build_android.sh release aarch64-linux-android
mkdir -p "$OUT"
cp target/leaf-android-libs/libleaf-aarch64-linux-android.so "$OUT/libleaf.so"
test -s "$OUT/libleaf.so"
sha256sum "$OUT/libleaf.so"
