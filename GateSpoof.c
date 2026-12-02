// GateSpoof.c — runtime OS-version spoof for RYUMA EXTERNAL / ASSTAXIT
//
// Build: xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=14.0 \
//          -O2 -dynamiclib -Wl,-undefined,dynamic_lookup \
//          -Wl,-install_name,@executable_path/Frameworks/bypass.dylib \
//          -o bypass.dylib GateSpoof.c
//
// v4 — self-report file so the result is provable on the device:
//   Files → On My iPhone → RYUMA EXTERNAL → gatespoof-log.txt
//   The file lists every hook, whether it was found, and what each returns.
// v5 — forced Foundation/UIKit load before hook lookup (dylib init runs
//      earlier than the app's frameworks). Crashed: passed a C string to
//      -stringByAppendingPathComponent:, PAC fault inside objc_msgSend.
// v6 — that call now builds an NSString first. Report file writes cleanly.
//
// History:
//   v1  dlsym(RTLD_NEXT) inside the sysctlbyname interpose -> recursion inside
//       libSystem init -> 0x8BADF00D watchdog kill on launch.
//   v2  forward path via sysctlnametomib + sysctl (not interposed), readiness flag.
//   v3  also spoof kern.osproductversion (the iOS version string).
//   v4  self-report file + explicit status per hook.

#include <stddef.h>
#include <stdarg.h>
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
extern id NSSearchPathForDirectoriesInDomains(NSUInteger directory, NSUInteger domainMask, BOOL expandTilde);
extern void *dlopen(const char *path, int mode);
#define RTLD_NOW_LOCAL 2

extern int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen);
extern int sysctlnametomib(const char *name, int *mibp, size_t *sizep);
extern int sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen);

static const char *kFakeBuild   = "23G83";   // 26.6.1 device build
static const char *kFakeVersion = "26.6.1";

#define NS_DOCUMENTS 9
#define NS_USER_DOMAIN_MASK 1
#define NS_UTF8 4

typedef struct {
    NSUInteger majorVersion;
    NSUInteger minorVersion;
    NSUInteger patchVersion;
} OSVersion;

static const OSVersion kFakeOS = {26, 6, 1};

static volatile int g_ready = 0;

// Report buffer: built during the constructor, written once at the end.
static char g_report[4096];
static size_t g_report_len = 0;

static void report(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void report(const char *fmt, ...) {
    if (g_report_len >= sizeof(g_report) - 1) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(g_report + g_report_len, sizeof(g_report) - g_report_len, fmt, ap);
    va_end(ap);
    if (n > 0) g_report_len += (size_t)n;
    if (g_report_len > sizeof(g_report) - 1) g_report_len = sizeof(g_report) - 1;
}

static void logline(const char *msg) {
    fprintf(stderr, "[gatespoof] %s\n", msg);
    fflush(stderr);
}

static void write_report_file(void) {
    id dirs = NSSearchPathForDirectoriesInDomains(NS_DOCUMENTS, NS_USER_DOMAIN_MASK, 1);
    if (!dirs) return;
    id docs = ((id (*)(id, SEL))objc_msgSend)(dirs, sel_registerName("firstObject"));
    if (!docs) return;

    // The selector takes an NSString, not a C string. Passing const char *
    // here is what crashed v5 with a PAC fault inside objc_msgSend.
    id suffix = ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"),
        "gatespoof-log.txt");
    if (!suffix) return;

    id path = ((id (*)(id, SEL, id))objc_msgSend)(
        docs, sel_registerName("stringByAppendingPathComponent:"), suffix);
    if (!path) return;
    id text = ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), g_report);
    if (!text) return;
    ((BOOL (*)(id, SEL, id, BOOL, NSUInteger, id))objc_msgSend)(
        text, sel_registerName("writeToFile:atomically:encoding:error:"), path, 1, NS_UTF8, (id)0);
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
        if (strcmp(name, "kern.osversion") == 0)             sub = kFakeBuild;
        else if (strcmp(name, "kern.osproductversion") == 0) sub = kFakeVersion;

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
    return make_string("Version 26.6.1 (Build 23G83)");
}

// ---- UIDevice ------------------------------------------------------------

static id ud_systemVersion(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return make_string(kFakeVersion);
}

// ---- wiring --------------------------------------------------------------

static void hook(Class cls, const char *clsname, const char *sel, void *imp) {
    if (!cls) { report("%s: CLASS MISSING\n", clsname); return; }
    Method m = class_getInstanceMethod(cls, sel_registerName(sel));
    if (!m) { report("%s -%s: SELECTOR MISSING\n", clsname, sel); return; }
    method_setImplementation(m, imp);
    report("%s -%s: hooked\n", clsname, sel);
}

__attribute__((constructor)) static void gate_init(void) {
    report("gatespoof v6\n");
    report("reporting iOS %s / %s\n\n", kFakeVersion, kFakeBuild);

    // A dylib's initializers run before the app's own frameworks are pulled in,
    // so NSProcessInfo / UIDevice may not exist yet. Force the images in first.
    void *foundation = dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", RTLD_NOW_LOCAL);
    void *uikit = dlopen("/System/Library/Frameworks/UIKit.framework/UIKit", RTLD_NOW_LOCAL);
    report("dlopen Foundation: %s\n", foundation ? "ok" : "failed");
    report("dlopen UIKit: %s\n\n", uikit ? "ok" : "failed");

    Class pi = objc_getClass("NSProcessInfo");
    Class ud = objc_getClass("UIDevice");

    report("NSProcessInfo class: %s\n", pi ? "found" : "MISSING");
    report("UIDevice class: %s\n\n", ud ? "found" : "MISSING");

    hook(pi, "NSProcessInfo", "operatingSystemVersion", (void *)sp_operatingSystemVersion);
    hook(pi, "NSProcessInfo", "isOperatingSystemAtLeastVersion:", (void *)sp_isAtLeast);
    hook(pi, "NSProcessInfo", "operatingSystemVersionString", (void *)sp_versionString);
    hook(ud, "UIDevice", "systemVersion", (void *)ud_systemVersion);

    report("\nsysctlbyname: kern.osversion -> %s\n", kFakeBuild);
    report("sysctlbyname: kern.osproductversion -> %s\n", kFakeVersion);

    g_ready = 1;

    report("\nstatus: ready\n");
    write_report_file();
    logline("loaded, report written");
}
