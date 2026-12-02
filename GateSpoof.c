// GateSpoof.c — runtime OS-version spoof for RYUMA EXTERNAL / ASSTAXIT
//
// Build: xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=14.0 \
//          -O2 -dynamiclib -Wl,-undefined,dynamic_lookup \
//          -Wl,-install_name,@executable_path/Frameworks/bypass.dylib \
//          -o bypass.dylib GateSpoof.c
//
// v2 — no dlsym in the sysctlbyname path. The previous build interposed
// sysctlbyname and then resolved the original with dlsym(RTLD_NEXT), which
// runs before libSystem finishes initialising and recurses straight back into
// the interpose. Result: 8badf00d watchdog kill on launch.
//
// The forward path now goes sysctlnametomib + sysctl, which are plain syscall
// wrappers and are not interposed, so there is nothing to recurse into. A
// readiness flag keeps the spoof disabled during early dyld/libSystem init.

#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <sys/types.h>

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
extern int sysctlnametomib(const char *name, int *mibp, size_t *sizep);
extern int sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen);

static const char *kFakeBuild = "23G83";   // 26.6.1 device build
static const char *kFakeVersion = "26.6.1";

typedef struct {
    NSUInteger majorVersion;
    NSUInteger minorVersion;
    NSUInteger patchVersion;
} OSVersion;

static const OSVersion kFakeOS = {26, 6, 1};

// Set once our constructor has run. Anything earlier forwards untouched.
static volatile int g_ready = 0;

static void logline(const char *msg) {
    fprintf(stderr, "[gatespoof] %s\n", msg);
    fflush(stderr);
}

// ---- sysctlbyname --------------------------------------------------------

static int forward_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                void *newp, size_t newlen) {
    if (!name) return -1;
    int mib[16];
    size_t miblen = sizeof(mib) / sizeof(mib[0]);
    if (sysctlnametomib(name, mib, &miblen) != 0) return -1;
    return sysctl(mib, (u_int)miblen, oldp, oldlenp, newp, newlen);
}

static int fake_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                             void *newp, size_t newlen) {
    if (g_ready && name && oldp && oldlenp) {
        const char *sub = NULL;
        if (strcmp(name, "kern.osversion") == 0)        sub = kFakeBuild;   // 23G83
        else if (strcmp(name, "kern.osproductversion") == 0) sub = kFakeVersion; // 26.6.1

        if (sub) {
            size_t need = strlen(sub) + 1;
            if (*oldlenp < need) return -1;
            memcpy(oldp, sub, need);
            *oldlenp = need;
            return 0;
        }
    }
    return forward_sysctlbyname(name, oldp, oldlenp, newp, newlen);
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

static id make_string(const char *utf8) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"),
        sel_registerName("stringWithUTF8String:"), utf8);
}

static id sp_versionString(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return make_string(kFakeVersion);
}

// ---- UIDevice ------------------------------------------------------------

static id ud_systemVersion(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return make_string(kFakeVersion);
}

// ---- wiring --------------------------------------------------------------

static void hook(Class cls, const char *sel, void *imp, const char *label) {
    if (!cls) { logline("class missing"); return; }
    Method m = class_getInstanceMethod(cls, sel_registerName(sel));
    if (!m) {
        fprintf(stderr, "[gatespoof] missing -%s\n", sel);
        return;
    }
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

    g_ready = 1;
    logline("reporting iOS 26.6.1 / 23G83");
}
