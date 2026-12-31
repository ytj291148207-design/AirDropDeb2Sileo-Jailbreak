// AirDropDeb2Sileo （隔空投送兼容Sileo) — AirDrop-received .deb
// files can be opened in Sileo's install page from the accept
// prompt. No settings, no helper app, no log files, always on.
// iOS 15.0–17.3.1, rootless + RootHide.
//
// Mechanism (researched, not guessed):
//   * AirDrop receiving is run by the sharingd daemon; after accept,
//     sharingd hands the file to LaunchServices, and the receiving
//     app sees UIApplicationOpenURLOptionsSourceApplicationKey =
//     com.apple.sharingd. So the open decision happens in sharingd,
//     NOT in SpringBoard — hooking LSApplicationWorkspace in
//     SpringBoard alone would never see the AirDrop open call.
//   * ElleKit injection into sharingd is proven on both rootless and
//     RootHide (e.g. AirDropIPAFix, tested iOS 16 palera1n RootHide /
//     iOS 18 Dopamine RootHide, hooks sharingd; ElleKit injector
//     evaluates Bundles/Classes/Executables filters for daemons too).
//     We inject into sharingd (primary) and SpringBoard (same hooks,
//     harmless there, covers any SB-originated .deb open).
//   * In those processes we hook LSApplicationWorkspace's open entry
//     points. A file URL whose extension is .deb is redirected to an
//     LSOpenOperation using Sileo (org.coolstar.SileoStore, verified
//     bundle ID) instead of the system default handler / picker.
//     applicationForOpeningResource: also answers Sileo for .deb so
//     any "which app opens this" query upstream picks Sileo.
//   * Rejected routes: editing Sileo's Info.plist LSHandlerRank
//     (lost on every Sileo update, breaks its signature); writing
//     the LaunchServices default-handler database from postinst
//     (private DB, no supported iOS API, fragile across resprings).
//
// Scope / safety:
//   * Only .deb file URLs are touched. Every other file, URL scheme
//     and AirDrop transfer goes through the original implementation
//     untouched.
//   * If Sileo is not installed, everything falls back to the
//     original system behaviour — the file is never swallowed.
//   * Multiple .deb files in one AirDrop: sharingd opens them one
//     call per file, each call is redirected individually.
//   * Tapping a .deb inside Files/Safari is NOT covered: that open
//     call originates in those apps' processes, which we do not
//     inject into. This plugin is AirDrop-first by design.
//   * All private-API use is runtime-resolved and guarded; a missing
//     class/selector disables that hook instead of crashing
//     sharingd/SpringBoard. Hook install retries a few times in
//     case MobileCoreServices classes register late.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dispatch/dispatch.h>
#import <stdlib.h>
#import <string.h>

static NSString *const kADSileoBundleID = @"org.coolstar.SileoStore";

// Reentrancy guard: our redirect calls back into
// operationToOpenResource:usingApplication:userInfo:, which we also
// hook. The guard keeps that inner call on the original path.
// Plain static, not __thread: the old build's MH_HAS_TLV_DESCRIPTORS
// flag (0x900085 vs known-good 0x100085) was its only Mach-O header
// difference from ScrollshotURL/ScreenshotTools.
static BOOL gADRedirecting = NO;

typedef BOOL (*ADOpenURLIMP)(id, SEL, id);
typedef BOOL (*ADOpenURLOptionsIMP)(id, SEL, id, id);
typedef BOOL (*ADOpenURLOptionsErrorIMP)(id, SEL, id, id, id *);
typedef id (*ADOperationIMP)(id, SEL, id, id, id);
typedef id (*ADOperationUniqueIMP)(id, SEL, id, id, id, id);
typedef id (*ADOperationDelegateIMP)(id, SEL, id, id, id, id, id);
typedef id (*ADAppForResourceIMP)(id, SEL, id);

static ADOpenURLIMP gOrigOpenURL = NULL;
static ADOpenURLOptionsIMP gOrigOpenURLOptions = NULL;
static ADOpenURLOptionsIMP gOrigOpenSensitiveURL = NULL;
static ADOpenURLOptionsErrorIMP gOrigOpenURLOptionsError = NULL;
static ADOperationIMP gOrigOperation = NULL;
static ADOperationUniqueIMP gOrigOperationUnique = NULL;
static ADOperationDelegateIMP gOrigOperationDelegate = NULL;
static ADAppForResourceIMP gOrigAppForResource = NULL;
static ADAppForResourceIMP gOrigAppsAvailable = NULL;
static ADAppForResourceIMP gOrigAppForURL = NULL;
static ADAppForResourceIMP gOrigAppsForURL = NULL;
static ADAppForResourceIMP gOrigAppsForContentType = NULL;
static ADAppForResourceIMP gOrigAppForContentType = NULL;
typedef BOOL (*ADCanOpenIMP)(id, SEL, id);
static ADCanOpenIMP gOrigCanOpenURL = NULL;
typedef BOOL (*ADOpenWithAppIMP)(id, SEL, id, id);
static ADOpenWithAppIMP gOrigOpenURLWithApp = NULL;

static NSURL *ADURLFromResource(id resource) {
    if ([resource isKindOfClass:[NSURL class]]) return resource;
    if ([resource isKindOfClass:[NSString class]]) {
        NSString *string = resource;
        if ([string hasPrefix:@"/"]) return [NSURL fileURLWithPath:string];
        return [NSURL URLWithString:string];
    }
    return nil;
}

static BOOL ADIsDebFileURL(id resource) {
    NSURL *url = ADURLFromResource(resource);
    if (!url || !url.isFileURL) return NO;
    return [url.pathExtension.lowercaseString isEqualToString:@"deb"];
}

// LSApplicationProxy for Sileo, or nil if Sileo is not installed.
// A proxy can exist as a placeholder for uninstalled apps, so also
// honour isInstalled / bundleURL when the proxy exposes them.
static id ADSileoProxy(void) {
    Class proxyClass = objc_getClass("LSApplicationProxy");
    if (!proxyClass) return nil;
    SEL sel = sel_registerName("applicationProxyForIdentifier:");
    if (![proxyClass respondsToSelector:sel]) return nil;
    id proxy = ((id (*)(id, SEL, id))objc_msgSend)(proxyClass, sel,
                                                    kADSileoBundleID);
    if (!proxy) return nil;
    @try {
        SEL installedSel = sel_registerName("isInstalled");
        if ([proxy respondsToSelector:installedSel] &&
            !((BOOL (*)(id, SEL))objc_msgSend)(proxy, installedSel)) {
            return nil;
        }
        SEL bundleURLSel = sel_registerName("bundleURL");
        if ([proxy respondsToSelector:bundleURLSel]) {
            NSURL *bundleURL =
                ((id (*)(id, SEL))objc_msgSend)(proxy, bundleURLSel);
            if (bundleURL && bundleURL.isFileURL &&
                ![[NSFileManager defaultManager]
                    fileExistsAtPath:bundleURL.path]) {
                return nil;
            }
        }
    } @catch (__unused NSException *e) {
        return nil;
    }
    return proxy;
}

// The "application" argument of operationToOpenResource: is a bundle
// ID string on newer iOS and an LSApplicationProxy on older builds.
// Match whichever shape the caller used.
static id ADApplicationArgumentLike(id originalApplication, id sileoProxy) {
    if ([originalApplication isKindOfClass:[NSString class]]) {
        return kADSileoBundleID;
    }
    if (originalApplication && sileoProxy) return sileoProxy;
    // Caller passed nil (system picks): hand over the proxy if we
    // have one, else the bundle ID string.
    return sileoProxy ?: kADSileoBundleID;
}

// Open the .deb in Sileo via an LSOpenOperation. Returns YES only if
// the operation was created and started; caller falls back to the
// original implementation otherwise.
static BOOL ADOpenDebInSileo(id workspace, NSURL *url, id userInfo) {
    id proxy = ADSileoProxy();
    if (!proxy) return NO;
    SEL sel = sel_registerName("operationToOpenResource:usingApplication:userInfo:");
    if (![workspace respondsToSelector:sel]) return NO;
    id operation = nil;
    gADRedirecting = YES;
    @try {
        operation = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
            workspace, sel, url, ADApplicationArgumentLike(nil, proxy),
            [userInfo isKindOfClass:[NSDictionary class]] ? userInfo : nil);
    } @catch (__unused NSException *e) {
        operation = nil;
    }
    gADRedirecting = NO;
    if (!operation) return NO;
    @try {
        if ([operation respondsToSelector:@selector(start)]) {
            [operation start];
            return YES;
        }
    } @catch (__unused NSException *e) {}
    return NO;
}

static BOOL ADShouldRedirect(id resource) {
    return !gADRedirecting && ADIsDebFileURL(resource);
}

static BOOL ADOpenURLHook(id self, SEL _cmd, id url) {
    if (ADShouldRedirect(url) &&
        ADOpenDebInSileo(self, ADURLFromResource(url), nil)) {
        return YES;
    }
    return gOrigOpenURL ? gOrigOpenURL(self, _cmd, url) : NO;
}

static BOOL ADOpenURLOptionsHook(id self, SEL _cmd, id url, id options) {
    if (ADShouldRedirect(url) &&
        ADOpenDebInSileo(self, ADURLFromResource(url), options)) {
        return YES;
    }
    return gOrigOpenURLOptions ? gOrigOpenURLOptions(self, _cmd, url, options)
                                : NO;
}

static BOOL ADOpenSensitiveURLHook(id self, SEL _cmd, id url, id options) {
    if (ADShouldRedirect(url) &&
        ADOpenDebInSileo(self, ADURLFromResource(url), options)) {
        return YES;
    }
    return gOrigOpenSensitiveURL
               ? gOrigOpenSensitiveURL(self, _cmd, url, options)
               : NO;
}

static BOOL ADOpenURLOptionsErrorHook(id self, SEL _cmd, id url, id options,
                                      id *error) {
    if (ADShouldRedirect(url) &&
        ADOpenDebInSileo(self, ADURLFromResource(url), options)) {
        return YES;
    }
    return gOrigOpenURLOptionsError
               ? gOrigOpenURLOptionsError(self, _cmd, url, options, error)
               : NO;
}

// sharingd may build the open operation itself (e.g. after the user
// picks an app, or for the default handler). Swap the application
// to Sileo for .deb resources and let the original build it.
static id ADOperationHook(id self, SEL _cmd, id resource, id application,
                          id userInfo) {
    if (ADShouldRedirect(resource)) {
        id proxy = ADSileoProxy();
        if (proxy) {
            application = ADApplicationArgumentLike(application, proxy);
        }
    }
    return gOrigOperation
               ? gOrigOperation(self, _cmd, resource, application, userInfo)
               : nil;
}

static id ADOperationUniqueHook(id self, SEL _cmd, id resource,
                                id application, id uniqueID, id userInfo) {
    if (ADShouldRedirect(resource)) {
        id proxy = ADSileoProxy();
        if (proxy) {
            application = ADApplicationArgumentLike(application, proxy);
        }
    }
    return gOrigOperationUnique ? gOrigOperationUnique(self, _cmd, resource,
                                                       application, uniqueID,
                                                       userInfo)
                                : nil;
}

static id ADOperationDelegateHook(id self, SEL _cmd, id resource,
                                  id application, id uniqueID, id userInfo,
                                  id delegate) {
    if (ADShouldRedirect(resource)) {
        id proxy = ADSileoProxy();
        if (proxy) {
            application = ADApplicationArgumentLike(application, proxy);
        }
    }
    return gOrigOperationDelegate
               ? gOrigOperationDelegate(self, _cmd, resource, application,
                                        uniqueID, userInfo, delegate)
               : nil;
}

// "Which app opens this?" — answer Sileo for .deb so upstream
// default-handler/picker logic never offers another app first.
static id ADAppForResourceHook(id self, SEL _cmd, id resource) {
    if (ADIsDebFileURL(resource)) {
        id proxy = ADSileoProxy();
        if (proxy) return proxy;
    }
    return gOrigAppForResource ? gOrigAppForResource(self, _cmd, resource)
                               : nil;
}

static id ADAppsAvailableHook(id self, SEL _cmd, id resource) {
    if (ADIsDebFileURL(resource)) {
        id proxy = ADSileoProxy();
        if (proxy) return @[proxy];
    }
    return gOrigAppsAvailable ? gOrigAppsAvailable(self, _cmd, resource)
                              : nil;
}


// --- pre-accept determination layer (added after device retest:
// prompt still showed "needs an app from the App Store", so the
// determination does not reach the open entry points above).
// Answer Sileo for .deb on every LS query shape we can hook,

static id ADAppForURLHook(id self, SEL _cmd, id url) {
    if (ADIsDebFileURL(url)) {
        id proxy = ADSileoProxy();
        if (proxy) return proxy;
    }
    return gOrigAppForURL ? gOrigAppForURL(self, _cmd, url) : nil;
}

static id ADAppsForURLHook(id self, SEL _cmd, id url) {
    if (ADIsDebFileURL(url)) {
        id proxy = ADSileoProxy();
        if (proxy) return @[proxy];
    }
    return gOrigAppsForURL ? gOrigAppsForURL(self, _cmd, url) : nil;
}

static BOOL ADIsDebContentType(id type) {
    NSString *identifier = nil;
    if ([type isKindOfClass:[NSString class]]) identifier = type;
    else if ([type respondsToSelector:@selector(identifier)])
        identifier = [type identifier];
    if (!identifier) return NO;
    return [identifier containsString:@"debian"] ||
           [identifier hasSuffix:@".deb"] ||
           [identifier hasSuffix:@"deb-archive"];
}

static id ADAppsForContentTypeHook(id self, SEL _cmd, id type) {
    if (ADIsDebContentType(type)) {
        id proxy = ADSileoProxy();
        if (proxy) return @[proxy];
    }
    return gOrigAppsForContentType
               ? gOrigAppsForContentType(self, _cmd, type) : nil;
}

static id ADAppForContentTypeHook(id self, SEL _cmd, id type) {
    if (ADIsDebContentType(type)) {
        id proxy = ADSileoProxy();
        if (proxy) return proxy;
    }
    return gOrigAppForContentType
               ? gOrigAppForContentType(self, _cmd, type) : nil;
}

static BOOL ADCanOpenURLHook(id self, SEL _cmd, id url) {
    BOOL orig = gOrigCanOpenURL ? gOrigCanOpenURL(self, _cmd, url) : NO;
    if (ADIsDebFileURL(url)) {
        if (ADSileoProxy()) return YES;
    }
    return orig;
}

static BOOL ADOpenURLWithAppHook(id self, SEL _cmd, id url, id app) {
    if (ADShouldRedirect(url) &&
        ADOpenDebInSileo(self, ADURLFromResource(url), nil)) {
        return YES;
    }
    return gOrigOpenURLWithApp ? gOrigOpenURLWithApp(self, _cmd, url, app)
                                : NO;
}

static BOOL ADInstallHook(Class cls, const char *selectorName, IMP hook,
                          void **originalSlot) {
    if (*originalSlot) return YES;
    Method method = class_getInstanceMethod(cls, sel_registerName(selectorName));
    if (!method) return NO;
    *originalSlot = (void *)method_getImplementation(method);
    method_setImplementation(method, hook);
    return YES;
}

static BOOL ADInstallHooks(void) {
    Class workspaceClass = objc_getClass("LSApplicationWorkspace");
    if (!workspaceClass) return NO;
    BOOL any = NO;
    any |= ADInstallHook(workspaceClass, "openURL:",
                         (IMP)ADOpenURLHook, (void **)&gOrigOpenURL);
    any |= ADInstallHook(workspaceClass, "openURL:withOptions:",
                         (IMP)ADOpenURLOptionsHook,
                         (void **)&gOrigOpenURLOptions);
    any |= ADInstallHook(workspaceClass, "openSensitiveURL:withOptions:",
                         (IMP)ADOpenSensitiveURLHook,
                         (void **)&gOrigOpenSensitiveURL);
    any |= ADInstallHook(workspaceClass, "openURL:withOptions:error:",
                         (IMP)ADOpenURLOptionsErrorHook,
                         (void **)&gOrigOpenURLOptionsError);
    any |= ADInstallHook(workspaceClass,
                         "operationToOpenResource:usingApplication:userInfo:",
                         (IMP)ADOperationHook, (void **)&gOrigOperation);
    any |= ADInstallHook(
        workspaceClass,
        "operationToOpenResource:usingApplication:uniqueDocumentIdentifier:userInfo:",
        (IMP)ADOperationUniqueHook, (void **)&gOrigOperationUnique);
    any |= ADInstallHook(
        workspaceClass,
        "operationToOpenResource:usingApplication:uniqueDocumentIdentifier:userInfo:delegate:",
        (IMP)ADOperationDelegateHook, (void **)&gOrigOperationDelegate);
    any |= ADInstallHook(workspaceClass, "applicationForOpeningResource:",
                         (IMP)ADAppForResourceHook,
                         (void **)&gOrigAppForResource);
    any |= ADInstallHook(workspaceClass,
                         "applicationsAvailableForOpeningResource:",
                         (IMP)ADAppsAvailableHook,
                         (void **)&gOrigAppsAvailable);
    any |= ADInstallHook(workspaceClass, "applicationForOpeningURL:",
                         (IMP)ADAppForURLHook, (void **)&gOrigAppForURL);
    any |= ADInstallHook(workspaceClass,
                         "applicationsAvailableForOpeningURL:",
                         (IMP)ADAppsForURLHook, (void **)&gOrigAppsForURL);
    any |= ADInstallHook(workspaceClass,
                         "applicationsAvailableForOpeningContentType:",
                         (IMP)ADAppsForContentTypeHook,
                         (void **)&gOrigAppsForContentType);
    any |= ADInstallHook(workspaceClass,
                         "applicationForOpeningContentType:",
                         (IMP)ADAppForContentTypeHook,
                         (void **)&gOrigAppForContentType);
    any |= ADInstallHook(workspaceClass, "canOpenURL:",
                         (IMP)ADCanOpenURLHook, (void **)&gOrigCanOpenURL);
    any |= ADInstallHook(workspaceClass, "openURL:withApplication:",
                         (IMP)ADOpenURLWithAppHook,
                         (void **)&gOrigOpenURLWithApp);
    return any;
}


// --- SpringBoard alert layer (2027-01-01 device-verified: prompt
// gained a working "用 Sileo 打开" option). Handler determination
// runs in sharingd, which RootHide does not inject into, so the LS
// hooks above are never asked there. SpringBoard owns presenting
// the accept prompt, so intercept presentation and rewrite the
// unknown-handler prompt to Sileo / Files / Decline (see
// ADTransformAlert). Everything runtime-resolved; no UIKit link
// (same source also builds the sharingd dylib).

static NSMutableSet *gADSeenDebs = nil;
// Landed .deb path -> @{attempts, dueTick, verifying}. An entry is
// only dropped after Sileo is seen frontmost or retries run out;
// the old code marked entries seen before opening, so one failed
// open silently ate the transfer until a userspace restart.
static NSMutableDictionary *gADPendingDebs = nil;
static NSTimer *gADWatchTimer = nil;
static int gADWatchTicks = 0;
static BOOL gADOpenedAny = NO;
static BOOL gADFallbackDone = NO;
static BOOL gADAlertHooked = NO;

static id ADSend0(id obj, const char *selName) {
    if (!obj) return nil;
    SEL sel = sel_registerName(selName);
    if (![obj respondsToSelector:sel]) return nil;
    @try {
        return ((id (*)(id, SEL))objc_msgSend)(obj, sel);
    } @catch (__unused NSException *e) { return nil; }
}

static NSArray *ADLandingDirs(void) {
    return @[
        @"/var/mobile/Downloads",
        @"/var/mobile/Library/Mobile Documents/com~apple~CloudDocs/Downloads",
        @"/var/mobile/Library/Mobile Documents",
        @"/var/mobile/Documents",
    ];
}

static void ADScanDebs(NSMutableSet *into) {
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *dir in ADLandingDirs()) {
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:dir];
        NSString *rel = nil;
        int scanned = 0;
        while ((rel = [en nextObject]) && scanned++ < 4000) {
            if ([en level] > 4) { [en skipDescendants]; continue; }
            if (![rel.pathExtension.lowercaseString
                     isEqualToString:@"deb"]) continue;
            NSString *path = [dir stringByAppendingPathComponent:rel];
            NSDictionary *attrs = [fm attributesOfItemAtPath:path
                                                       error:nil];
            [into addObject:[NSString stringWithFormat:@"%@|%@|%@",
                             path, attrs[NSFileModificationDate],
                             attrs[NSFileSize]]];
        }
    }
}

// Copy the landed file somewhere Sileo can always read; the Files
// landing spot may be iCloud-backed or moved away under us.
static NSString *ADStageDebCopy(NSString *path) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dir = @"/var/mobile/Library/AirDropDeb2Sileo/Incoming";
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES
                   attributes:nil error:nil];
    NSString *dest = [dir stringByAppendingPathComponent:
                      path.lastPathComponent];
    [fm removeItemAtPath:dest error:nil];
    if ([fm copyItemAtPath:path toPath:dest error:nil]) return dest;
    return path;
}

// Second open route when the LSOpenOperation silently goes
// nowhere: original openURL:withApplication: straight to Sileo.
static BOOL ADOpenDebViaWorkspace(NSURL *url) {
    Class wsClass = objc_getClass("LSApplicationWorkspace");
    id ws = ADSend0(wsClass, "defaultWorkspace");
    if (!ws || !gOrigOpenURLWithApp) return NO;
    @try {
        return gOrigOpenURLWithApp(ws,
            sel_registerName("openURL:withApplication:"),
            url, kADSileoBundleID);
    } @catch (__unused NSException *e) { return NO; }
}

static BOOL ADTryOpenDeb(NSString *path, int attempt) {
    NSString *staged = ADStageDebCopy(path);
    NSURL *url = [NSURL fileURLWithPath:staged];
    Class wsClass = objc_getClass("LSApplicationWorkspace");
    id ws = ADSend0(wsClass, "defaultWorkspace");
    if (attempt % 2 == 0) {
        if (ws && ADOpenDebInSileo(ws, url, nil)) return YES;
        return ADOpenDebViaWorkspace(url);
    }
    if (ADOpenDebViaWorkspace(url)) return YES;
    return ws && ADOpenDebInSileo(ws, url, nil);
}

// Bundle ID of the frontmost app, or nil if it cannot be read.
static NSString *ADFrontmostBundleID(void) {
    @try {
        Class sbClass = objc_getClass("SpringBoard");
        id app = ADSend0(sbClass, "sharedApplication");
        id front = ADSend0(app, "_accessibilityFrontMostApplication");
        NSString *bid = ADSend0(front, "bundleIdentifier");
        if ([bid isKindOfClass:[NSString class]]) return bid;
    } @catch (__unused NSException *e) {}
    return nil;
}

static void ADWatchTick(void) {
    gADWatchTicks++;
    NSMutableSet *now = [NSMutableSet set];
    ADScanDebs(now);
    NSMutableSet *fresh = [now mutableCopy];
    [fresh minusSet:gADSeenDebs ?: [NSSet set]];
    for (NSString *entry in fresh) {
        NSString *path = [entry componentsSeparatedByString:@"|"].firstObject;
        [gADSeenDebs addObject:entry];
        if (!gADPendingDebs[path]) {
            gADPendingDebs[path] = [@{
                @"attempts": @0, @"dueTick": @(gADWatchTicks),
                @"verifying": @NO,
            } mutableCopy];
        }
    }
    // Snapshot race / same-name overwrite fallback: nothing landed
    // fresh after 20s, take the newest .deb touched in the last
    // 3 minutes instead of giving up on the transfer.
    if (!gADFallbackDone && !gADOpenedAny &&
        gADPendingDebs.count == 0 && gADWatchTicks >= 40) {
        gADFallbackDone = YES;
        NSFileManager *fm = [NSFileManager defaultManager];
        NSString *newest = nil;
        NSDate *newestDate = nil;
        for (NSString *entry in now) {
            NSString *path =
                [entry componentsSeparatedByString:@"|"].firstObject;
            NSDate *date = [fm attributesOfItemAtPath:path error:nil]
                               [NSFileModificationDate];
            if (date && [date timeIntervalSinceNow] > -180 &&
                (!newestDate || [date compare:newestDate] ==
                                     NSOrderedDescending)) {
                newest = path;
                newestDate = date;
            }
        }
        if (newest) {
            gADPendingDebs[newest] = [@{
                @"attempts": @0, @"dueTick": @(gADWatchTicks),
                @"verifying": @NO,
            } mutableCopy];
        }
    }
    for (NSString *path in [gADPendingDebs.allKeys copy]) {
        NSMutableDictionary *state = gADPendingDebs[path];
        if (gADWatchTicks < [state[@"dueTick"] intValue]) continue;
        int attempts = [state[@"attempts"] intValue];
        if ([state[@"verifying"] boolValue]) {
            NSString *front = ADFrontmostBundleID();
            if ([front isEqualToString:kADSileoBundleID] ||
                attempts >= 4) {
                [gADPendingDebs removeObjectForKey:path];
                continue;
            }
            // Open call claimed success but Sileo never came
            // forward: retry on the other route, up to 4 attempts.
            state[@"verifying"] = @NO;
            state[@"dueTick"] = @(gADWatchTicks);
        }
        if (![[NSFileManager defaultManager] fileExistsAtPath:path]) {
            [gADPendingDebs removeObjectForKey:path];
            continue;
        }
        BOOL sent = ADTryOpenDeb(path, attempts);
        state[@"attempts"] = @(attempts + 1);
        gADOpenedAny = YES;
        if (sent) {
            state[@"verifying"] = @YES;
            state[@"dueTick"] = @(gADWatchTicks + 5); // verify in 2.5s
        } else {
            state[@"dueTick"] = @(gADWatchTicks + 6); // retry in 3s
        }
    }
    if (gADWatchTicks > 600) { // ~5 min at 0.5s
        [gADWatchTimer invalidate];
        gADWatchTimer = nil;
        [gADPendingDebs removeAllObjects];
    }
}

// Synchronous arm: snapshot BEFORE the accept action runs, so a
// fast landing can never slip into the baseline unseen. The old
// dispatch_async arm raced the accept it was supposed to watch.
static void ADArmLandingWatch(void) {
    if (!gADSeenDebs) gADSeenDebs = [NSMutableSet set];
    if (!gADPendingDebs) gADPendingDebs = [NSMutableDictionary dictionary];
    [gADSeenDebs removeAllObjects];
    [gADPendingDebs removeAllObjects];
    ADScanDebs(gADSeenDebs);
    gADWatchTicks = 0;
    gADOpenedAny = NO;
    gADFallbackDone = NO;
    [gADWatchTimer invalidate];
    gADWatchTimer = nil;
    Class timerClass = objc_getClass("NSTimer");
    SEL sel = sel_registerName(
        "scheduledTimerWithTimeInterval:repeats:block:");
    if (timerClass && [timerClass respondsToSelector:sel]) {
        gADWatchTimer = ((id (*)(id, SEL, double, BOOL, id))objc_msgSend)(
            timerClass, sel, 0.5, YES, ^(id t) { ADWatchTick(); });
    }
}

// Invoke a UIAlertAction's handler block (private _handler ivar).
static BOOL ADInvokeAction(id action) {
    Class cls = object_getClass(action);
    while (cls) {
        Ivar ivar = class_getInstanceVariable(cls, "_handler");
        if (ivar) {
            id handler = nil;
            @try { handler = object_getIvar(action, ivar); }
            @catch (__unused NSException *e) {}
            if (handler) {
                void (^block)(id) = handler;
                block(action);
                return YES;
            }
            return NO;
        }
        cls = class_getSuperclass(cls);
    }
    return NO;
}


// The stock prompt has NO Sileo option at all, only App Store /
// Files / Decline. Rewrite it before presentation to:
//   用 Sileo 打开 / 使用“文件”打开 / 拒绝
// and drop the "needs an app from the App Store" sentence from the
// message, keeping the sender/file part. Tapping Sileo accepts via
// the Files action and the landing watch forwards the landed .deb
// to Sileo; tapping Files just lands the file (watch not armed).
static id ADMakeSileoAction(id filesAction) {
    Class actionClass = objc_getClass("UIAlertAction");
    SEL sel = sel_registerName("actionWithTitle:style:handler:");
    if (!actionClass || ![actionClass respondsToSelector:sel]) return nil;
    return ((id (*)(id, SEL, id, NSInteger, id))objc_msgSend)(
        actionClass, sel, @"用 Sileo 打开", 0, ^(id action) {
            ADArmLandingWatch();
            if (filesAction) ADInvokeAction(filesAction);
        });
}

static BOOL ADIsAppStoreAction(id action) {
    NSString *t = ADSend0(action, "title") ?: @"";
    return [t containsString:@"App Store"];
}
static BOOL ADIsFilesAction(id action) {
    NSString *t = ADSend0(action, "title") ?: @"";
    return [t containsString:@"文件"] ||
           [t.lowercaseString containsString:@"files"];
}
static BOOL ADIsDeclineAction(id action) {
    NSString *t = ADSend0(action, "title") ?: @"";
    return [t containsString:@"拒绝"] ||
           [t.lowercaseString containsString:@"decline"];
}

// Mutable _actions ivar of UIAlertController (runtime-resolved).
static NSMutableArray *ADMutableActions(id alertController) {
    Class cls = object_getClass(alertController);
    while (cls) {
        Ivar ivar = class_getInstanceVariable(cls, "_actions");
        if (ivar) {
            id value = nil;
            @try { value = object_getIvar(alertController, ivar); }
            @catch (__unused NSException *e) {}
            if ([value isKindOfClass:[NSMutableArray class]])
                return value;
            if ([value isKindOfClass:[NSArray class]]) {
                NSMutableArray *copy = [value mutableCopy];
                @try {
                    object_setIvar(alertController, ivar, copy);
                    return copy;
                } @catch (__unused NSException *e) { return nil; }
            }
            return nil;
        }
        cls = class_getSuperclass(cls);
    }
    return nil;
}

static void ADRewriteMessage(id alertController) {
    NSString *message = ADSend0(alertController, "message");
    if (![message containsString:@"App Store"]) return;
    NSString *clean = nil;
    NSRange zh = [message rangeOfString:@"需要使用"];
    NSRange en = [message rangeOfString:@" needs "];
    if (zh.location != NSNotFound && zh.location > 0) {
        clean = [[message substringToIndex:zh.location]
                    stringByAppendingString:@"。"];
    } else if (en.location != NSNotFound && en.location > 0) {
        clean = [[message substringToIndex:en.location]
                    stringByAppendingString:@"."];
    } else {
        clean = @"选择打开方式。";
    }
    SEL sel = sel_registerName("setMessage:");
    if ([alertController respondsToSelector:sel]) {
        @try {
            ((void (*)(id, SEL, id))objc_msgSend)(alertController, sel,
                                                  clean);
        } @catch (__unused NSException *e) {}
    }
}

static void ADTransformAlert(id alertController) {
    @try {
        NSString *title = ADSend0(alertController, "title");
        NSString *message = ADSend0(alertController, "message");
        BOOL isAirDrop = [title containsString:@"隔空投送"] ||
            [title.lowercaseString containsString:@"airdrop"] ||
            [message containsString:@"App Store"];
        if (!isAirDrop) return;
        NSArray *actions = ADSend0(alertController, "actions");
        id filesAction = nil, declineAction = nil, sileoAction = nil;
        BOOL hasAppStore = NO;
        for (id action in actions ?: @[]) {
            if (ADIsFilesAction(action)) filesAction = action;
            else if (ADIsDeclineAction(action)) declineAction = action;
            else if (ADIsAppStoreAction(action)) hasAppStore = YES;
            else if ([ADSend0(action, "title") containsString:@"Sileo"])
                sileoAction = action;
        }
        // Only the unknown-handler prompt (App Store offered) with a
        // Files fallback, and only when Sileo is actually installed;
        // otherwise leave the system prompt untouched.
        if (!filesAction || !hasAppStore || !ADSileoProxy()) return;
        if (!sileoAction) sileoAction = ADMakeSileoAction(filesAction);
        if (!sileoAction) return;
        NSMutableArray *mutable = ADMutableActions(alertController);
        if (mutable) {
            NSMutableArray *ordered = [NSMutableArray array];
            [ordered addObject:sileoAction];
            [ordered addObject:filesAction];
            if (declineAction) [ordered addObject:declineAction];
            for (id action in actions ?: @[]) {
                if (action == filesAction || action == declineAction ||
                    action == sileoAction || ADIsAppStoreAction(action))
                    continue;
                [ordered addObject:action];
            }
            [mutable setArray:ordered];
        } else {
            // Fallback: cannot reorder, at least add the Sileo option.
            SEL addSel = sel_registerName("addAction:");
            if ([alertController respondsToSelector:addSel])
                ((void (*)(id, SEL, id))objc_msgSend)(alertController,
                                                      addSel, sileoAction);
        }
        ADRewriteMessage(alertController);
    } @catch (__unused NSException *e) {}
}

typedef void (*ADPresentIMP)(id, SEL, id, BOOL, id);
static ADPresentIMP gOrigPresent = NULL;
static void ADPresentHook(id self, SEL _cmd, id vc, BOOL animated,
                          id completion) {
    @try {
        NSString *cls = NSStringFromClass(object_getClass(vc));
        if ([cls containsString:@"Alert"]) ADTransformAlert(vc);
    } @catch (__unused NSException *e) {}
    if (gOrigPresent) gOrigPresent(self, _cmd, vc, animated, completion);
}

typedef void (*ADActivateIMP)(id, SEL, id);
static ADActivateIMP gOrigActivate = NULL;
static void ADActivateHook(id self, SEL _cmd, id item) {
    @try {
        id controller = ADSend0(item, "alertController");
        if (controller) ADTransformAlert(controller);
    } @catch (__unused NSException *e) {}
    if (gOrigActivate) gOrigActivate(self, _cmd, item);
}

static void ADInstallAlertHooks(void) {
    if (gADAlertHooked) return;
    Class vcClass = objc_getClass("UIViewController");
    if (vcClass) {
        ADInstallHook(vcClass,
                      "presentViewController:animated:completion:",
                      (IMP)ADPresentHook, (void **)&gOrigPresent);
    }
    Class itemsClass = objc_getClass("SBAlertItemsController");
    if (itemsClass) {
        ADInstallHook(itemsClass, "activateAlertItem:",
                      (IMP)ADActivateHook, (void **)&gOrigActivate);
    }
    gADAlertHooked = (gOrigPresent != NULL || gOrigActivate != NULL);
}


__attribute__((constructor))
static void AirDropDeb2SileoInit(void) {
    @autoreleasepool {
        // C-string process check: no ObjC messaging in the
        // constructor before the host process is fully up.
        const char *process = getprogname();
        if (!process ||
            (strcmp(process, "sharingd") != 0 &&
             strcmp(process, "SpringBoard") != 0)) {
            return;
        }
        if (ADInstallHooks()) {
            if (strcmp(process, "SpringBoard") == 0)
                ADInstallAlertHooks();
            return;
        }
        // MobileCoreServices may not be registered yet at injection
        // time; retry a few times, then stay inert rather than
        // destabilise sharingd/SpringBoard.
        for (int i = 1; i <= 5; i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                         (int64_t)i * 2 * NSEC_PER_SEC),
                           dispatch_get_main_queue(), ^{
                if (!gOrigOpenURLOptions && !gOrigOperation) {
                    if (ADInstallHooks() &&
                        strcmp(getprogname() ?: "", "SpringBoard") == 0)
                        ADInstallAlertHooks();
                }
            });
        }
    }
}
