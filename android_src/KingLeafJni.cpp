#include <jni.h>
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
