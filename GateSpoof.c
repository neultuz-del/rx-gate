// GateSpoof.c — runtime OS-version spoof for RYUMA EXTERNAL / ASSTAXIT
// Build:  xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=14.0 \
//           -O2 -dynamiclib -Wl,-undefined,dynamic_lookup \
//           -Wl,-install_name,@executable_path/Frameworks/bypass.dylib \
//           -o bypass.dylib GateSpoof.c
//
// What it does: the app reads the running iOS build (kern.osversion) and the
// OS version, compares them against a compiled-in table, and refuses to start
// the kernel exploit when the build is not listed. This dylib answers those
// queries with iOS 26.6.1 / build 23G83 so the policy check passes.
//
// It changes nothing about the kernel exploit itself. If the exploit still
// fails afterwards, the log will say where.

#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <dlfcn.h>

typedef unsigned long NSUInteger;
typedef signed char BOOL;
typedef struct objc_class *Class;
typedef struct objc_object *id;
typedef struct objc_selector *SEL;
typedef struct objc_method *Method;

extern id objc_getClass(const char *name);
extern SEL sel_registerName(const char *name);
extern Method class_getInstanceMethod(Class cls, SEL name);
extern void *method_setImplementation(Method m, void *imp);
extern id objc_msgSend(id self, SEL op, ...);
extern int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen);

// The tuple the app treats as supported.
static const char *kFakeBuild = "23G83";      // 26.6.1 device build
static const char *kFakeVersion = "26.6.1";

typedef struct {
    NSUInteger majorVersion;
    NSUInteger minorVersion;
    NSUInteger patchVersion;
} OSVersion;

static const OSVersion kFakeOS = {26, 6, 1};

static void logline(const char *msg) {
    fprintf(stderr, "[gatespoof] %s\n", msg);
    fflush(stderr);
}

// ---- NSProcessInfo -------------------------------------------------------

static OSVersion sp_operatingSystemVersion(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return kFakeOS;
}

static BOOL sp_isAtLeast(id self, SEL _cmd, OSVersion want) {
    (void)self; (void)_cmd;
    if (want.majorVersion != kFakeOS.majorVersion)
        return want.majorVersion < kFakeOS.majorVersion;
    if (want.minorVersion != kFakeOS.minorVersion)
        return want.minorVersion < kFakeOS.minorVersion;
    return want.patchVersion <= kFakeOS.patchVersion;
}

static id sp_versionString(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"),
        sel_registerName("stringWithUTF8String:"), kFakeVersion);
}

// ---- UIDevice ------------------------------------------------------------

static id ud_systemVersion(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"),
        sel_registerName("stringWithUTF8String:"), kFakeVersion);
}

// ---- sysctlbyname --------------------------------------------------------

static int (*real_sysctlbyname)(const char *, void *, size_t *, void *, size_t);

static int fake_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                             void *newp, size_t newlen) {
    if (name && strcmp(name, "kern.osversion") == 0 && oldp && oldlenp) {
        size_t need = strlen(kFakeBuild) + 1;
        if (*oldlenp < need) return -1;
        memcpy(oldp, kFakeBuild, need);
        *oldlenp = need;
        return 0;
    }
    if (!real_sysctlbyname)
        real_sysctlbyname = (int (*)(const char *, void *, size_t *, void *, size_t))
            dlsym((void *)-2, "sysctlbyname"); // RTLD_NEXT
    if (!real_sysctlbyname) return -1;
    return real_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

#define DYLD_INTERPOSE(_replacement, _replacee)                                 \
    __attribute__((used)) static struct {                                       \
        const void *replacement;                                                \
        const void *replacee;                                                   \
    } _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_replacement,                             \
        (const void *)(unsigned long)&_replacee                                 \
    };

DYLD_INTERPOSE(fake_sysctlbyname, sysctlbyname)

// ---- wiring --------------------------------------------------------------

static void hook(Class cls, const char *sel, void *imp, const char *label) {
    if (!cls) { logline("class missing"); return; }
    Method m = class_getInstanceMethod(cls, sel_registerName(sel));
    if (!m) { fprintf(stderr, "[gatespoof] missing -%s\n", sel); return; }
    method_setImplementation(m, imp);
    fprintf(stderr, "[gatespoof] hooked %s\n", label);
}

__attribute__((constructor)) static void gate_init(void) {
    logline("loaded");

    hook(objc_getClass("NSProcessInfo"), "operatingSystemVersion",
         (void *)sp_operatingSystemVersion, "NSProcessInfo.operatingSystemVersion");
    hook(objc_getClass("NSProcessInfo"), "isOperatingSystemAtLeastVersion:",
         (void *)sp_isAtLeast, "NSProcessInfo.isOperatingSystemAtLeastVersion:");
    hook(objc_getClass("NSProcessInfo"), "operatingSystemVersionString",
         (void *)sp_versionString, "NSProcessInfo.operatingSystemVersionString");
    hook(objc_getClass("UIDevice"), "systemVersion",
         (void *)ud_systemVersion, "UIDevice.systemVersion");

    logline("reporting iOS 26.6.1 / 23G83");
}
