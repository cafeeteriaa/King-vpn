#include <jni.h>

extern "C" void leaf_set_jvm(JavaVM* vm);
extern "C" void leaf_unset_jvm();
extern "C" void leaf_set_protect_socket_callback(JNIEnv* env, jclass callback_class, jstring method_name);
extern "C" void leaf_unset_protect_socket_callback();

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    leaf_set_jvm(vm);
    return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM*, void*) {
    leaf_unset_protect_socket_callback();
    leaf_unset_jvm();
}

JNIEXPORT void JNICALL Java_com_kingvpn_king_1vpn_KingLeafNative_setProtectSocketCallback(
        JNIEnv* env, jclass callback_class, jstring method_name) {
    leaf_set_protect_socket_callback(env, callback_class, method_name);
}


#include <cstdint>

extern "C" int32_t leaf_run_with_config_string_and_tun_fd(uint16_t runtime_id, const char* config, int32_t tun_fd);
extern "C" bool leaf_is_running(uint16_t runtime_id);
extern "C" bool leaf_shutdown(uint16_t runtime_id);

extern "C" JNIEXPORT jint JNICALL
Java_com_kingvpn_king_1vpn_KingLeafNative_run(JNIEnv* env, jclass, jint runtime_id, jstring config, jint tun_fd) {
    if (config == nullptr || tun_fd < 0) return 1;
    const char* text = env->GetStringUTFChars(config, nullptr);
    if (text == nullptr) return 1;
    const int32_t result = leaf_run_with_config_string_and_tun_fd(
        static_cast<uint16_t>(runtime_id), text, static_cast<int32_t>(tun_fd));
    env->ReleaseStringUTFChars(config, text);
    return static_cast<jint>(result);
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_kingvpn_king_1vpn_KingLeafNative_isRunning(JNIEnv*, jclass, jint runtime_id) {
    return leaf_is_running(static_cast<uint16_t>(runtime_id)) ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_kingvpn_king_1vpn_KingLeafNative_shutdown(JNIEnv*, jclass, jint runtime_id) {
    return leaf_shutdown(static_cast<uint16_t>(runtime_id)) ? JNI_TRUE : JNI_FALSE;
}
