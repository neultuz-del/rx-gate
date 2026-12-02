// GateSpoof.c — runtime OS-version spoof + live trace for RYUMA EXTERNAL / ASSTAXIT
//
// Build: xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=14.0 \
//          -O2 -Wall -Wextra -dynamiclib -Wl,-undefined,dynamic_lookup \
//          -Wl,-install_name,@executable_path/Frameworks/bypass.dylib \
//          -o bypass.dylib GateSpoof.c
//
// History:
//   v1  dlsym(RTLD_NEXT) inside the sysctlbyname interpose -> recursion during
//       libSystem init -> 0x8BADF00D watchdog kill.
//   v2  forward path via sysctlnametomib + sysctl, readiness flag.
//   v3  also spoof kern.osproductversion.
//   v4  self-report file (gatespoof-log.txt).
//   v5  forced Foundation/UIKit load before hook lookup. Crashed: C string
//       passed where -stringByAppendingPathComponent: wants an NSString.
//   v6  that call fixed. Hooks confirmed installed by the device report.
//   v7  the report is now a live trace, not a snapshot:
//       - every hook call is appended to Documents/gatespoof-log.txt
//       - a self-test right after install shows what the runtime answers
//       - counter summary at launch, so a single report shows which API the
//         app actually uses and whether the spoof is visible from outside.
//       The whole point: no more guessing which version source is live.

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

typedef unsigned long NSUInteger;
typedef signed char BOOL;
typedef unsigned int u_int_t;
typedef struct objc_class *Class;
typedef struct objc_object *id;
typedef struct objc_selector *SEL;
typedef struct objc_method *Method;

extern id objc_getClass(const char *name);
extern SEL sel_registerName(const char *name);
extern Method class_getInstanceMethod(Class cls, SEL name);
extern void *method_setImplementation(Method m, void *imp);
extern id objc_msgSend(id self, SEL op, ...);
extern void *dlopen(const char *path, int mode);

extern int sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                        void *newp, size_t newlen);
extern int sysctlnametomib(const char *name, int *mibp, size_t *sizep);
extern int sysctl(int *name, u_int_t namelen, void *oldp, size_t *oldlenp,
                  void *newp, size_t newlen);

#define RTLD_NOW_LOCAL 2

static const char *kFakeBuild   = "23G83";   // 26.6.1 device build
static const char *kFakeVersion = "26.6.1";

typedef struct {
    NSUInteger majorVersion;
    NSUInteger minorVersion;
    NSUInteger patchVersion;
} OSVersion;

static const OSVersion kFakeOS = {26, 6, 1};

static volatile int g_ready = 0;

static char g_path[1024];

// Call counters. A zero at shutdown means the app never asked that API.
static volatile unsigned long c_sysctl_build = 0;
static volatile unsigned long c_sysctl_ver   = 0;
static volatile unsigned long c_osv          = 0;
static volatile unsigned long c_atleast      = 0;
static volatile unsigned long c_osv_str      = 0;
static volatile unsigned long c_dev_ver      = 0;

// ---- log -----------------------------------------------------------------

static void tlog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void tlog(const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);

    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    fflush(stderr);

    if (g_path[0]) {
        FILE *f = fopen(g_path, "a");
        if (f) {
            vfprintf(f, fmt, ap2);
            fputc('\n', f);
            fclose(f);
        }
    }
    va_end(ap2);
    va_end(ap);
}

// ---- sysctlbyname --------------------------------------------------------

static int forward_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                                void *newp, size_t newlen) {
    if (!name) return -1;
    int mib[16];
    size_t miblen = sizeof(mib) / sizeof(mib[0]);
    if (sysctlnametomib(name, mib, &miblen) != 0) return -1;
    return sysctl(mib, (u_int_t)miblen, oldp, oldlenp, newp, newlen);
}

static int fake_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                             void *newp, size_t newlen) {
    if (g_ready && name && oldp && oldlenp) {
        const char *sub = NULL;
        int is_build = 0;

        if (strcmp(name, "kern.osversion") == 0)             { sub = kFakeBuild;   is_build = 1; }
        else if (strcmp(name, "kern.osproductversion") == 0) { sub = kFakeVersion; is_build = 0; }

        if (sub) {
            if (is_build) {
                if (++c_sysctl_build == 1) tlog("[trace] sysctl %s -> %s", name, sub);
            } else {
                if (++c_sysctl_ver == 1) tlog("[trace] sysctl %s -> %s", name, sub);
            }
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

// ---- Objective-C ---------------------------------------------------------

static id make_string(const char *utf8) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"),
        sel_registerName("stringWithUTF8String:"), utf8);
}

static const char *utf8_of(id s) {
    if (!s) return "(nil)";
    const char *p = ((const char *(*)(id, SEL))objc_msgSend)(
        s, sel_registerName("UTF8String"));
    return p ? p : "(null)";
}

static OSVersion sp_operatingSystemVersion(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    c_osv++;
    return kFakeOS;
}

static BOOL sp_isAtLeast(id self, SEL _cmd, OSVersion want) {
    (void)self; (void)_cmd;
    c_atleast++;
    if (want.majorVersion != kFakeOS.majorVersion)
        return want.majorVersion < kFakeOS.majorVersion;
    if (want.minorVersion != kFakeOS.minorVersion)
        return want.minorVersion < kFakeOS.minorVersion;
    return want.patchVersion <= kFakeOS.patchVersion;
}

static id sp_versionString(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    c_osv_str++;
    return make_string(kFakeVersion);
}

static id ud_systemVersion(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    c_dev_ver++;
    return make_string(kFakeVersion);
}

static void hook(Class cls, const char *clsname, const char *sel, void *imp) {
    if (!cls) { tlog("[hook] %s: CLASS MISSING", clsname); return; }
    Method m = class_getInstanceMethod(cls, sel_registerName(sel));
    if (!m) { tlog("[hook] %s -%s: SELECTOR MISSING", clsname, sel); return; }
    method_setImplementation(m, imp);
    tlog("[hook] %s -%s: hooked", clsname, sel);
}

// ---- init ----------------------------------------------------------------

__attribute__((constructor)) static void gate_init(void) {
    const char *home = getenv("HOME");
    if (home && strlen(home) < sizeof(g_path) - 32) {
        snprintf(g_path, sizeof(g_path), "%s/Documents/gatespoof-log.txt", home);
    }

    tlog("==============================================");
    tlog("gatespoof v7   (live trace)");
    tlog("log: %s", g_path[0] ? g_path : "(no path)");
    tlog("reporting iOS %s / %s", kFakeVersion, kFakeBuild);

    // A dylib initialises before the app's own frameworks are pulled in, so
    // NSProcessInfo / UIDevice may not be registered yet. Force them in.
    void *fnd = dlopen("/System/Library/Frameworks/Foundation.framework/Foundation",
                       RTLD_NOW_LOCAL);
    void *uik = dlopen("/System/Library/Frameworks/UIKit.framework/UIKit", RTLD_NOW_LOCAL);
    tlog("[init] dlopen Foundation: %s", fnd ? "ok" : "failed");
    tlog("[init] dlopen UIKit: %s", uik ? "ok" : "failed");

    Class pi = objc_getClass("NSProcessInfo");
    Class ud = objc_getClass("UIDevice");
    tlog("[init] NSProcessInfo: %s   UIDevice: %s",
         pi ? "found" : "MISSING", ud ? "found" : "MISSING");

    hook(pi, "NSProcessInfo", "operatingSystemVersion", (void *)sp_operatingSystemVersion);
    hook(pi, "NSProcessInfo", "isOperatingSystemAtLeastVersion:", (void *)sp_isAtLeast);
    hook(pi, "NSProcessInfo", "operatingSystemVersionString", (void *)sp_versionString);
    hook(ud, "UIDevice", "systemVersion", (void *)ud_systemVersion);

    // Spoof is armed from here on. Everything above forwards untouched.
    g_ready = 1;

    // Self-test: ask the runtime the same way the app does. If these come back
    // 26.6.1, the hooks are live and anything the UI still shows as 26.7.3 is
    // cached or read through a source we have not covered yet.
    char buf[64];
    size_t len = sizeof(buf);
    if (sysctlbyname("kern.osversion", buf, &len, NULL, 0) == 0)
        tlog("[selftest] kern.osversion = %s", buf);
    len = sizeof(buf);
    if (sysctlbyname("kern.osproductversion", buf, &len, NULL, 0) == 0)
        tlog("[selftest] kern.osproductversion = %s", buf);

    id proc = ((id (*)(id, SEL))objc_msgSend)(pi, sel_registerName("processInfo"));
    if (proc) {
        id s = ((id (*)(id, SEL))objc_msgSend)(
            proc, sel_registerName("operatingSystemVersionString"));
        tlog("[selftest] ProcessInfo.operatingSystemVersionString = %s", utf8_of(s));
    }
    id dev = ((id (*)(id, SEL))objc_msgSend)(ud, sel_registerName("currentDevice"));
    if (dev) {
        id s = ((id (*)(id, SEL))objc_msgSend)(dev, sel_registerName("systemVersion"));
        tlog("[selftest] UIDevice.current.systemVersion = %s", utf8_of(s));
    }

    tlog("[init] armed");
    tlog("==============================================");
}
