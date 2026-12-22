#include <jvmti.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>

static jvmtiEnv *g_jvmti = NULL;
static jrawMonitorID g_lock = NULL;
static FILE *g_file = NULL;

static void lock_enter(void) {
    if (g_jvmti && g_lock) (*g_jvmti)->RawMonitorEnter(g_jvmti, g_lock);
}

static void lock_exit(void) {
    if (g_jvmti && g_lock) (*g_jvmti)->RawMonitorExit(g_jvmti, g_lock);
}

static void write_method(jvmtiEnv *jvmti, jmethodID method, jint code_size, const void *addr) {
    if (!addr || code_size <= 0) return;
    jclass cls = NULL;
    if ((*jvmti)->GetMethodDeclaringClass(jvmti, method, &cls) != JVMTI_ERROR_NONE) return;
    char *cls_sig = NULL;
    char *name = NULL;
    char *sig = NULL;
    if ((*jvmti)->GetClassSignature(jvmti, cls, &cls_sig, NULL) != JVMTI_ERROR_NONE) return;
    if ((*jvmti)->GetMethodName(jvmti, method, &name, &sig, NULL) != JVMTI_ERROR_NONE) {
        if (cls_sig) (*jvmti)->Deallocate(jvmti, (unsigned char *)cls_sig);
        return;
    }

    char full[512];
    snprintf(full, sizeof(full), "%s%s%s", cls_sig ? cls_sig : "?", name ? name : "?", sig ? sig : "");
    lock_enter();
    if (g_file) {
        fprintf(g_file, "%lx %x %s\n", (unsigned long)(uintptr_t)addr, (unsigned)code_size, full);
        fflush(g_file);
    }
    lock_exit();

    if (cls_sig) (*jvmti)->Deallocate(jvmti, (unsigned char *)cls_sig);
    if (name) (*jvmti)->Deallocate(jvmti, (unsigned char *)name);
    if (sig) (*jvmti)->Deallocate(jvmti, (unsigned char *)sig);
}

static void JNICALL cb_compiled_load(
    jvmtiEnv *jvmti,
    jmethodID method,
    jint code_size,
    const void *method_loaded,
    jint map_length,
    const jvmtiAddrLocationMap *map,
    const void *compile_info
) {
    (void)map_length;
    (void)map;
    (void)compile_info;
    write_method(jvmti, method, code_size, method_loaded);
}

static jint setup_agent(JavaVM *vm) {
    if ((*vm)->GetEnv(vm, (void **)&g_jvmti, JVMTI_VERSION_1_2) != JNI_OK) return JNI_ERR;

    jvmtiCapabilities caps;
    memset(&caps, 0, sizeof(caps));
    caps.can_generate_compiled_method_load_events = 1;
    if ((*g_jvmti)->AddCapabilities(g_jvmti, &caps) != JVMTI_ERROR_NONE) return JNI_ERR;

    char path[256];
    snprintf(path, sizeof(path), "/tmp/rebug-java-%d.map", (int)getpid());
    g_file = fopen(path, "w");
    if (!g_file) return JNI_ERR;

    if ((*g_jvmti)->CreateRawMonitor(g_jvmti, "rebug_agent", &g_lock) != JVMTI_ERROR_NONE) {
        fclose(g_file);
        g_file = NULL;
        return JNI_ERR;
    }

    jvmtiEventCallbacks cb;
    memset(&cb, 0, sizeof(cb));
    cb.CompiledMethodLoad = cb_compiled_load;
    if ((*g_jvmti)->SetEventCallbacks(g_jvmti, &cb, (jint)sizeof(cb)) != JVMTI_ERROR_NONE) return JNI_ERR;
    if ((*g_jvmti)->SetEventNotificationMode(g_jvmti, JVMTI_ENABLE, JVMTI_EVENT_COMPILED_METHOD_LOAD, NULL) != JVMTI_ERROR_NONE) return JNI_ERR;
    (*g_jvmti)->GenerateEvents(g_jvmti, JVMTI_EVENT_COMPILED_METHOD_LOAD);
    return JNI_OK;
}

JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM *vm, char *options, void *reserved) {
    (void)options;
    (void)reserved;
    return setup_agent(vm);
}

JNIEXPORT jint JNICALL Agent_OnAttach(JavaVM *vm, char *options, void *reserved) {
    (void)options;
    (void)reserved;
    return setup_agent(vm);
}

JNIEXPORT void JNICALL Agent_OnUnload(JavaVM *vm) {
    (void)vm;
    lock_enter();
    if (g_file) {
        fclose(g_file);
        g_file = NULL;
    }
    lock_exit();
}
