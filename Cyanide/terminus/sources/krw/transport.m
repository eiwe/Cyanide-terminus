#import "transport.h"

#import <dlfcn.h>
#import <objc/message.h>
#import <stdio.h>
#import <unistd.h>
#import <sys/time.h>

static NSString *const KRWTransportErrorDomain = @"com.0xjohnny.krw.transport";
static const NSUInteger KRWLoadRetryLimit = 5;
static const NSUInteger KRWPendingUnloadHighWater = 4;
static const useconds_t KRWLoadRetryDelayUS = 400 * 1000;
static const int64_t KRWUnloadDelayNS = 1500 * NSEC_PER_MSEC;
static const NSTimeInterval KRWLoadAdmissionTimeout = 30.0;
// Panic #13: the last ANE load hangs (the connection queue's reply-dispatch
// worker starves under the held-memory conditions), the transport lock stays
// held, XPC traffic goes to zero, and aned's ~30 s idle teardown kfree's the
// smeared resource field. 60 s meant the bomb always won the race; 10 s
// lets a hung load self-heal and the lock release before the idle window.
static const NSTimeInterval KRWCloneLoadTimeout = 10.0;
/*
 * This is the compiler-service envelope used by the native H12 and H13
 * carriers. The compiler output is not used. Compilation makes the service
 * copy the sibling carrier into aned's trusted clone directory, from which
 * the carrier loads without a client sandbox token.
 */
static NSString *const KRWCloneMLIRBase64 =
    @"TUzvUg1NTElSMjIuMC4wZ2l0AAEfBQMHBwMHHQUJAQkLDxMXA7OVEwOVDw8PDwsLCwsLjwuPCw/zCwsPCwsPCw8LCwsLCwsL"
    @"GwsLEwsLCwsLCwsLCwsTCwsLDwsLHwsPCwcTCxsLEzMLMwsLDzMLCwsLFwsDEw8jCw8HEw8PGwLGBREFABEBBR2PkREBAQUN"
    @"DQkFDwURBRMlC0EBAAAAAAAAAEAAAAAAAAAAAQAAAAAAAAABAAAAAAAAAAUVJQtBABAAAAAAAABAAAAAAAAAAEAAAAAAAAAA"
    @"AgAAAAAAAAAFFxEFAQM7HwEhIyUZJykrLS8BMQEzNTc5Oz0/GUFDRQdHAUkbSwFNAU8bUQFTAVUDV1lbA10HX2FjB2VnaWtt"
    @"AQUZBRsRAR0FHQUfEQ0BBSERAQ0FIwUlBScFKQUrAQEFLREB6PE5BgUvBTERB4ICBTMFNQU3BTkFOwU9BT8FQQVDBUURASID"
    @"BUcFSQVLEQEJBU0FTxEBEIDABkAFUREPAQVTHwMDc3UFVQMFd3mDhQVXAQV7fwMLCQsNAw99ERMVFwVZAwsJCw0DD4ERExUX"
    @"BVsFXQEDhwMLCQsNAw+JERMVFwVfDREFYQVjF5OqAwEFZQEKBBsJBQICBQUJAQkBBgQJGwMRBwEKAgECBAUFAwMDAwRVBQFR"
    @"bx0BBwRDAwEFA1EFcQMHBC0DBwsFBwUHBQAFBgUDAwUBAwcEBQMFBgMBBQEAKhVn8gMFKTcPNTUNER8vGTspMS1PVys3MzVL"
    @"Qz0fLy8pHQoCJS81QTMZNT8LEQ0LFxkPCQsPEQltcHMAYnVpbHRpbgBtb2R1bGUAZnVuYwBhZGQAcmV0dXJuAGVsZW1lbnRU"
    @"eXBlAGludGVybGVhdmUAbmFtZQBzaGFwZQBzdHJpZGVzAGgxNGcAbXBzLmFkZFVuaXF1ZUlkVG9NTElSTG9jYXRpb25zAG1w"
    @"cy5hbGxvd2VkQ29tcHV0ZURldmljZXMAbXBzLmFuZUFyY2gAbXBzLmFuZUJvbmRlZENvbXBpbGVNb2RlAG1wcy5hbmVDb21w"
    @"aWxlclNwYXRpYWxTcGxpdHRpbmcAbXBzLmFuZUVuYWJsZUZXVG9GV1NpZ25hbABtcHMuYW5lRW5hYmxlTGF0ZUxhdGNoAG1w"
    @"cy5hbmVSZWdpb25zU0hBADdERjY4ODIyMjk5Q0NFRTRBNDgxOUMyNDc0Njc3OEFBMUZENDA2MENBMUNBQkEwNkQ1M0I0MzAw"
    @"NzQyMjNCQTJfRTNCMEM0NDI5OEZDMUMxNDlBRkJGNEM4OTk2RkI5MjQyN0FFNDFFNDY0OUI5MzRDQTQ5NTk5MUI3ODUyQjg1"
    @"NQBtcHMuY2FsbGFibGVzAG1wcy5jb21waWxlck9wdGlvbnMAbXBzLmRldmljZUFyY2hpdGVjdHVyZQBtcHMuZGV2aWNlR1BV"
    @"Q29yZUNvdW50AG1wcy5kZXZpY2VUeXBlAG1wcy5lbmFibGVBTkVDSFdSYW5rUHJvbW90aW9uAG1wcy5lbmFibGVBTkVDVmFs"
    @"aWRhdGlvbldvcmtmbG93AG1wcy5lbmFibGVDb21waWxlUmVzb3VyY2VzRm9yUGFja2FnZQBtcHMuZW5hYmxlTUxJUkRpYWdu"
    @"b3N0aWNzAG1wcy5lbmFibGVQYXJhbGxlbEVuY29kZQBtcHMuZW5hYmxlU2hhcGVFcXVpdmFsZW5jZQBtcHMuaW5jbHVkZURl"
    @"YnVnSW5mbwBtcHMubWF4aW11bU51bWJlck9mUGFyYWxsZWxFbmNvZGluZ1JlZ2lvbnMAbXBzLm1pbmltdW1OdW1iZXJPZk9w"
    @"c0luUGFyYWxsZWxSZWdpb24AbXBzLm9wdGltaXphdGlvbkxldmVsAG1wcy5vcHRpbWl6YXRpb25Qcm9maWxlAG1wcy5wcmVm"
    @"ZXJyZWREZXZpY2UAbXBzLnJlZHVjZWRQcmVjaXNpb25GYXN0TWF0aABtcHMuc2RrSW5mbwBtcHMuc2hhcGVGdW5jdGlvbkNv"
    @"dW50AG1wcy51c2VBTkVMTElSAGlvX2luZm8AaW5wdXQAbWFpbl9BTkVfcmVnaW9uXzBfMF9fYXJnMABtYWluX0FORV9yZWdp"
    @"b25fMF8wX19hcmcxAG91dHB1dABtYWluX0FORV9yZWdpb25fMF8wX19vdXQ6MABtYWluX0FORV9yZWdpb25fMF8wAHoAKG1w"
    @"c0ZpbGVMb2MpOiAvQXBwbGVJbnRlcm5hbC9MaWJyYXJ5L0J1aWxkUm9vdHMvNH5DYXg0dWdDckhmMWtCODVGS2hvMXRZbDhh"
    @"UURiVmJHZ2pudmNUMmcvTGlicmFyeS9DYWNoZXMvY29tLmFwcGxlLnhicy9UZW1wb3JhcnlEaXJlY3RvcnkuSDZKN2cwL1Nv"
    @"dXJjZXMvTWV0YWxQZXJmb3JtYW5jZVNoYWRlcnNHcmFwaC9tcHNncmFwaC9NZXRhbFBlcmZvcm1hbmNlU2hhZGVyc0dyYXBo"
    @"L0NvcmUvRmlsZXMvTVBTR3JhcGhVdGlsaXRpZXMubW0ACBUFBQEBCwGLAY0B";

static NSData *KRWCloneMLIR(NSString *architecture,
                            BOOL legacyMPSDialect) {
    NSData *decoded = [[NSData alloc]
        initWithBase64EncodedString:KRWCloneMLIRBase64 options:0];
    NSMutableData *retargeted = [decoded mutableCopy];
    NSData *oldArchitecture = [@"h14g"
        dataUsingEncoding:NSASCIIStringEncoding];
    NSRange range = [retargeted rangeOfData:oldArchitecture options:0
                                      range:NSMakeRange(0, retargeted.length)];
    if (decoded.length != 1917 || range.location == NSNotFound) return nil;

    NSData *replacement = [[architecture stringByAppendingString:@"g"]
        dataUsingEncoding:NSASCIIStringEncoding];
    if (replacement.length != 4) return nil;
    [retargeted replaceBytesInRange:range
                          withBytes:replacement.bytes
                             length:replacement.length];
    if (legacyMPSDialect && retargeted.length > 0x1b) {
        uint8_t *bytes = retargeted.mutableBytes;
        if (bytes[0x1b] == 0x1d) {
            // Older compilers accept MPS patch version 0x1b, not 0x1d.
            bytes[0x1b] = 0x1b;
        }
    }
    return [retargeted copy];
}

static NSString *KRWModelOperationName(KRWModelOperation operation) {
    switch (operation) {
        case KRWModelOperationZero: return @"zero";
        case KRWModelOperationMaximum: return @"max";
        case KRWModelOperationExactWrite: return @"exact";
        case KRWModelOperationRead: return @"read";
    }
    return nil;
}

@interface KRWModelUnloadTicket : NSObject
@property(nonatomic, strong) id model;
@property(nonatomic, strong) NSDictionary *options;
@property(nonatomic, strong) NSData *data;
@property(nonatomic, strong) NSURL *url;
@property(nonatomic) NSUInteger sequence;
@property(nonatomic) KRWModelOperation operation;
@property(nonatomic) BOOL claimed;
@end

@implementation KRWModelUnloadTicket
@end

@interface KRWModelLoadResult ()
@property(nonatomic, strong, nullable) KRWModelUnloadTicket *unloadTicket;
@end

@implementation KRWModelLoadResult
@end

static NSString *KRWErrorChain(NSError *error) {
    if (!error) return @"none";
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    NSMutableSet<NSValue *> *seen = [NSMutableSet set];
    NSError *cursor = error;
    while (cursor &&
           ![seen containsObject:[NSValue valueWithNonretainedObject:cursor]]) {
        [seen addObject:[NSValue valueWithNonretainedObject:cursor]];
        [parts addObject:[NSString stringWithFormat:@"%@:%ld %@",
            cursor.domain, (long)cursor.code,
            cursor.localizedDescription ?: @"no-description"]];
        id next = cursor.userInfo[NSUnderlyingErrorKey];
        cursor = [next isKindOfClass:NSError.class] ? next : nil;
    }
    return [parts componentsJoinedByString:@" -> "];
}

static BOOL KRWIsTransientResourceError(NSError *error) {
    NSMutableSet<NSValue *> *seen = [NSMutableSet set];
    NSError *cursor = error;
    while (cursor &&
           ![seen containsObject:[NSValue valueWithNonretainedObject:cursor]]) {
        [seen addObject:[NSValue valueWithNonretainedObject:cursor]];
        if ([cursor.domain isEqualToString:@"com.apple.appleneuralengine"] &&
            (cursor.code == 54 || cursor.code == 6)) {
            // Both codes report temporary program-slot exhaustion.
            return YES;
        }
        id next = cursor.userInfo[NSUnderlyingErrorKey];
        cursor = [next isKindOfClass:NSError.class] ? next : nil;
    }
    return NO;
}

static BOOL KRWIsReadPostStoreReject(NSError *error) {
    // Accept this reject only after the caller verifies and restores the relay.
    return [error.domain isEqualToString:@"com.apple.appleneuralengine"] &&
        error.code == 6 &&
        [error.userInfo[@"_ANEErrorUnderlyingStatus"] isKindOfClass:NSNumber.class] &&
        [error.userInfo[@"_ANEErrorUnderlyingStatus"] unsignedIntValue] == 2 &&
        [error.userInfo[@"_ANEErrorLoadStage"] isKindOfClass:NSNumber.class] &&
        [error.userInfo[@"_ANEErrorLoadStage"] unsignedIntValue] == 4;
}

static void KRWRemoveHeldObject(NSMutableArray *objects, id object) {
    NSUInteger index = [objects indexOfObjectIdenticalTo:object];
    if (index != NSNotFound) [objects removeObjectAtIndex:index];
}

static NSError *KRWTransportError(NSInteger code, NSString *description) {
    return [NSError errorWithDomain:KRWTransportErrorDomain code:code
        userInfo:@{NSLocalizedDescriptionKey: description ?: @"ANE transport error"}];
}

static id KRWSafeValue(id object, NSString *key) {
    if (!object || key.length == 0) return nil;
    @try {
        return [object valueForKey:key];
    } @catch (__unused NSException *exception) {
        return nil;
    }
}

static BOOL KRWHydrateClonedModel(
    id model, NSDictionary *attributes, uint64_t programHandle,
    uint64_t intermediateHandle, char queueDepth, uint32_t numInputs,
    uint32_t numOutputs, NSString *cacheIdentifier) {
    Class controllerClass = NSClassFromString(@"_ANEDeviceController");
    Class programClass = NSClassFromString(@"_ANEProgramForEvaluation");
    Class mapperClass = NSClassFromString(@"_ANEProgramIOSurfacesMapper");
    SEL updateSelector = NSSelectorFromString(
        @"updateModelAttributes:state:programHandle:intermediateBufferHandle:queueDepth:numInputs:numOutputs:");
    SEL controllerSelector =
        NSSelectorFromString(@"controllerWithProgramHandle:");
    SEL programSelector = NSSelectorFromString(
        @"programWithController:intermediateBufferHandle:queueDepth:");
    SEL mapperSelector = NSSelectorFromString(@"mapperWithController:");
    SEL setProgramSelector = NSSelectorFromString(@"setProgram:");
    SEL setMapperSelector = NSSelectorFromString(@"setMapper:");
    SEL setCacheSelector =
        NSSelectorFromString(@"setCacheURLIdentifier:");
    if (!controllerClass || !programClass || !mapperClass ||
        ![model respondsToSelector:updateSelector] ||
        ![model respondsToSelector:setProgramSelector] ||
        ![model respondsToSelector:setMapperSelector]) {
        return NO;
    }

    void (*update)(id, SEL, id, uint64_t, uint64_t, uint64_t, char,
                   uint32_t, uint32_t) =
        (void (*)(id, SEL, id, uint64_t, uint64_t, uint64_t, char,
                  uint32_t, uint32_t))objc_msgSend;
    update(model, updateSelector, attributes ?: @{}, 3, programHandle,
           intermediateHandle, queueDepth, numInputs, numOutputs);
    if ([model respondsToSelector:setCacheSelector]) {
        ((void (*)(id, SEL, id))objc_msgSend)(
            model, setCacheSelector, cacheIdentifier);
    }

    id controller = ((id (*)(id, SEL, uint64_t))objc_msgSend)(
        controllerClass, controllerSelector, programHandle);
    id program = ((id (*)(id, SEL, id, uint64_t, char))objc_msgSend)(
        programClass, programSelector, controller, intermediateHandle,
        queueDepth);
    id mapper = ((id (*)(id, SEL, id))objc_msgSend)(
        mapperClass, mapperSelector, controller);
    if (!controller || !program || !mapper) return NO;
    ((void (*)(id, SEL, id))objc_msgSend)(
        model, setProgramSelector, program);
    ((void (*)(id, SEL, id))objc_msgSend)(
        model, setMapperSelector, mapper);
    return YES;
}

static BOOL KRWDirectLoadClonedModel(
    id connection, id model, NSDictionary *options, unsigned int qos,
    NSError **resultError, NSException **resultException,
    uint64_t *resultHandle, uint32_t *resultNumInputs,
    uint32_t *resultNumOutputs) {
    SEL selector = NSSelectorFromString(
        @"loadModel:sandboxExtension:options:qos:withReply:");
    if (!connection || ![connection respondsToSelector:selector]) {
        if (resultError) {
            *resultError = KRWTransportError(
                21, @"aned clone connection lacks direct-load selector");
        }
        return NO;
    }

    __block BOOL success = NO;
    __block BOOL hydrated = NO;
    __block NSError *replyError = nil;
    __block uint64_t programHandle = 0;
    __block uint32_t numInputs = 0;
    __block uint32_t numOutputs = 0;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    void (^reply)(BOOL, NSDictionary *, uint64_t, uint64_t, char,
                  unsigned int, unsigned int, NSString *, NSError *) =
        ^(BOOL ok, NSDictionary *attributes, uint64_t handle,
          uint64_t intermediateHandle, char queueDepth,
          unsigned int inputs, unsigned int outputs,
          NSString *cacheIdentifier, NSError *error) {
            success = ok;
            replyError = error;
            programHandle = handle;
            numInputs = inputs;
            numOutputs = outputs;
            if (ok) {
                hydrated = KRWHydrateClonedModel(
                    model, attributes, handle, intermediateHandle,
                    queueDepth, inputs, outputs, cacheIdentifier);
            }
            dispatch_semaphore_signal(done);
        };

    NSException *caught = nil;
    @try {
        ((void (*)(id, SEL, id, id, NSDictionary *, unsigned int, id))
            objc_msgSend)(connection, selector, model, nil, options, qos,
                          reply);
    } @catch (NSException *exception) {
        caught = exception;
    }
    long waitResult = caught ? 0 : dispatch_semaphore_wait(
        done, dispatch_time(DISPATCH_TIME_NOW,
            (int64_t)(KRWCloneLoadTimeout * NSEC_PER_SEC)));
    if (caught) {
        if (resultException) *resultException = caught;
        return NO;
    }
    if (waitResult != 0) {
        replyError = KRWTransportError(22,
            @"timed out waiting for direct clone load reply");
        success = NO;
    } else if (success && !hydrated) {
        replyError = KRWTransportError(23,
            @"cloned ANE model loaded but runtime hydration failed");
        success = NO;
    }
    if (resultError) *resultError = replyError;
    if (resultHandle) *resultHandle = programHandle;
    if (resultNumInputs) *resultNumInputs = numInputs;
    if (resultNumOutputs) *resultNumOutputs = numOutputs;
    return success;
}

@interface KRWTransport ()
- (NSString *)installReplyHook;
// The _client ivar lives in the class extension further down (declared after
// this category); the hook reads it through this accessor (implemented in
// the main @implementation, where the ivar is visible) so the category
// compiles.
- (id)replyHookClientObject;
@end

#pragma mark - beta47 instrument A: the connection reply hook

// Reply signature of the connection's
// loadModel:sandboxExtension:options:qos:withReply: (same shape the
// KRWDirectLoadClonedModel reply block already uses). Handle-hunt candidate
// 1: the err=53 loads ride the direct model-proxy path where the
// programHandle proxy getter is structurally 0 (plan step 0: zero "clone"
// lines in every chain log), so the only place a handle can surface is this
// reply -- logged even when ok=NO, because the post-store-reject happens in
// the reply path itself.
typedef void (^KRWConnectionReplyBlock)(BOOL ok, NSDictionary *attributes,
                                        uint64_t handle,
                                        uint64_t intermediateHandle,
                                        char queueDepth, uint32_t numInputs,
                                        uint32_t numOutputs,
                                        NSString *cacheIdentifier,
                                        NSError *error);

static void (^sKRWReplyTrace)(NSString *line);
static IMP sKRWReplyOriginalImp;
static SEL sKRWReplySelector;
static NSString *sKRWReplyHookClassName;

static NSLock *KRWReplyTraceLock(void) {
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSLock new]; });
    return lock;
}

static NSString *KRWReplyErrorSummary(NSError *error) {
    NSString *description = error.localizedDescription ?: @"";
    if (description.length <= 80) return description;
    return [description substringToIndex:80];
}

@implementation KRWTransport (ReplyHook)

// Class-level method_setImplementation on the first class that resolves
// loadModel:sandboxExtension:options:qos:withReply:. Candidate order:
// _ANEDaemonConnection (and its superclasses) first -- it covers clients
// whose runtime class inherits the hook -- then the _client runtime class
// chain. The wrapper is a pure forward: log (when the trace is live) then
// call the original imp with a wrapped reply block that logs and forwards.
// The wrapper never touches transport state.
- (NSString *)installReplyHook {
    if (sKRWReplyOriginalImp) {
        return [NSString stringWithFormat:@"already installed on %@",
            sKRWReplyHookClassName ?: @"?"];
    }
    SEL selector = NSSelectorFromString(
        @"loadModel:sandboxExtension:options:qos:withReply:");
    if (!selector) return @"hook: selector unavailable";
    NSMutableArray<Class> *candidates = [NSMutableArray array];
    for (Class cls = NSClassFromString(@"_ANEDaemonConnection"); cls;
         cls = class_getSuperclass(cls)) {
        if ([candidates containsObject:cls]) break;
        [candidates addObject:cls];
    }
    for (Class cls = object_getClass([self replyHookClientObject]); cls;
         cls = class_getSuperclass(cls)) {
        if ([candidates containsObject:cls]) continue;
        [candidates addObject:cls];
    }
    for (Class cls in candidates) {
        if (![cls instancesRespondToSelector:selector]) continue;
        Method method = class_getInstanceMethod(cls, selector);
        if (!method) continue;
        // __block so the wrapper sees the original imp even if a call lands
        // between setImplementation and the assignment below (nothing loads
        // during startForTarget, but the box makes it airtight).
        __block IMP originalImp = 0;
        __block SEL hookSelector = selector;
        IMP hook = imp_implementationWithBlock(
            ^(id self, id model, id sandboxExtension, NSDictionary *options,
              unsigned int qos, KRWConnectionReplyBlock reply) {
                KRWConnectionReplyBlock originalReply = reply;
                KRWConnectionReplyBlock wrapped = ^(
                        BOOL ok, NSDictionary *attributes,
                        uint64_t handle, uint64_t intermediateHandle,
                        char queueDepth, uint32_t numInputs,
                        uint32_t numOutputs, NSString *cacheIdentifier,
                        NSError *error) {
                    void (^trace)(NSString *) = nil;
                    NSLock *lock = KRWReplyTraceLock();
                    [lock lock];
                    trace = sKRWReplyTrace;
                    [lock unlock];
                    if (trace) {
                        trace([NSString stringWithFormat:
                            @"KRW REPLY ok=%d handle=0x%llx interm=0x%llx "
                             @"err=%ld %@",
                            ok, (unsigned long long)handle,
                            (unsigned long long)intermediateHandle,
                            (long)error.code,
                            KRWReplyErrorSummary(error)]);
                    }
                    if (originalReply) {
                        originalReply(ok, attributes, handle,
                                      intermediateHandle, queueDepth,
                                      numInputs, numOutputs,
                                      cacheIdentifier, error);
                    }
                };
                ((void (*)(id, SEL, id, id, NSDictionary *, unsigned int, id))
                    originalImp)(self, hookSelector, model,
                                 sandboxExtension, options, qos, wrapped);
            });
        IMP original = method_setImplementation(method, hook);
        if (!original) return @"hook: method_setImplementation returned NULL";
        originalImp = original;
        sKRWReplyOriginalImp = original;
        sKRWReplySelector = selector;
        sKRWReplyHookClassName = NSStringFromClass(cls);
        return [NSString stringWithFormat:@"installed on %@",
            NSStringFromClass(cls)];
    }
    return @"no selector on _ANEDaemonConnection or the client class chain";
}

- (void)setReplyTraceBlock:(void (^)(NSString *))block {
    NSLock *lock = KRWReplyTraceLock();
    [lock lock];
    sKRWReplyTrace = [block copy];
    [lock unlock];
}

- (NSString *)replyHookStatus {
    if (sKRWReplyOriginalImp) {
        return [NSString stringWithFormat:@"installed on %@",
            sKRWReplyHookClassName ?: @"?"];
    }
    return @"not installed";
}

@end

@interface KRWTransport () {
    void *_framework;
    id _client;
    Class _modelClass;
    SEL _modelSelector;
    SEL _loadSelector;
    SEL _unloadSelector;
    SEL _handleSelector;
    SEL _inputsSelector;
    SEL _outputsSelector;
    NSMutableArray *_heldObjects;
    id _lastPingedModel;
    dispatch_queue_t _cleanupQueue;
    dispatch_queue_t _unloadQueue;
    BOOL _sessionHintSent;
    BOOL _hintSweepDone;
    NSString *_lastHintPath;
    NSLock *_loadAdmissionLock;
    NSCondition *_unloadCondition;
    NSUInteger _pendingUnloads;
    NSUInteger _unloadFailureCount;
    NSString *_lastUnloadFailure;
    NSURL *_modelDirectory;
    NSString *_cloneArchitecture;
    NSData *_cloneMLIR;
    NSData *_legacyCloneMLIR;
    unsigned int _qos;
    NSUInteger _sequence;
    BOOL _useCloneTransport;
    BOOL _cloneOnDirectFailure;
    BOOL _traceCarrierLifetime;
    BOOL _cloneDialectResolved;
    BOOL _stopReadRetriesAfterObservedStore;
    BOOL _started;
}
@end

@implementation KRWTransport

- (id)replyHookClientObject {
    return _client;
}

- (void)setStopReadRetriesAfterObservedStore:(BOOL)enabled {
    @synchronized (self) {
        _stopReadRetriesAfterObservedStore = enabled;
    }
}

- (BOOL)startForTarget:(const KRWTarget *)target error:(NSError **)error {
    @synchronized (self) {
        if (_started) return YES;
        if (!target) {
            if (error) *error = KRWTransportError(1, @"missing derived target");
            return NO;
        }

        if (!_framework) {
            _framework = dlopen(
                "/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine",
                RTLD_NOW | RTLD_LOCAL);
        }
        Class clientClass = NSClassFromString(@"_ANEClient");
        Class qosClass = NSClassFromString(@"_ANEQoSMapper");
        _modelClass = NSClassFromString(@"_ANEModel");
        if (!_framework || !clientClass || !qosClass || !_modelClass) {
            if (error) *error = KRWTransportError(1, @"private ANE framework/classes unavailable");
            return NO;
        }

        SEL qosSelector = NSSelectorFromString(@"aneDefaultTaskQoS");
        SEL sharedSelector = NSSelectorFromString(@"sharedConnection");
        _modelSelector = NSSelectorFromString(@"modelAtURL:key:");
        _loadSelector = NSSelectorFromString(@"loadModel:options:qos:error:");
        _unloadSelector =
            NSSelectorFromString(@"unloadModel:options:qos:error:");
        _handleSelector = NSSelectorFromString(@"programHandle");
        _inputsSelector = NSSelectorFromString(@"numInputs");
        _outputsSelector = NSSelectorFromString(@"numOutputs");
        if (![(id)qosClass respondsToSelector:qosSelector] ||
            ![(id)clientClass respondsToSelector:sharedSelector] ||
            ![(id)_modelClass respondsToSelector:_modelSelector]) {
            if (error) *error = KRWTransportError(2, @"private ANE selectors unavailable");
            return NO;
        }

        _qos = ((unsigned int (*)(id, SEL))objc_msgSend)((id)qosClass,
                                                         qosSelector);
        _client = ((id (*)(id, SEL))objc_msgSend)((id)clientClass,
                                                  sharedSelector);
        if (!_client || _qos != 0x15U ||
            ![_client respondsToSelector:_loadSelector] ||
            ![_client respondsToSelector:_unloadSelector]) {
            if (error) *error = KRWTransportError(3,
                [NSString stringWithFormat:@"ANE client/qos mismatch (%u)", _qos]);
            return NO;
        }

        const BOOL clonePrepared = target->cloneArchitecture != NULL;
        _cloneOnDirectFailure = clonePrepared &&
            target->cloneOnDirectFailure;
        _useCloneTransport = clonePrepared &&
            !target->cloneOnDirectFailure;
        _cloneArchitecture = clonePrepared ?
            @(target->cloneArchitecture) : nil;
        _traceCarrierLifetime = target->traceCarrierLifetime;
        _cloneMLIR = clonePrepared ?
            KRWCloneMLIR(_cloneArchitecture,
                         target->cloneUsesLegacyMPSDialect) : nil;
        _legacyCloneMLIR = clonePrepared ?
            KRWCloneMLIR(_cloneArchitecture, YES) : nil;
        _cloneDialectResolved = NO;
        if (_traceCarrierLifetime) {
            fprintf(stderr,
                "KRW TRACE clone arch=%s fallback=%d legacy=%d carrier=carrier.%s.espresso.hwx\n",
                _cloneArchitecture.UTF8String ?: "?",
                target->cloneOnDirectFailure,
                target->cloneUsesLegacyMPSDialect,
                _cloneArchitecture.uppercaseString.UTF8String ?: "?");
        }
        if (clonePrepared) {
            SEL modelWithConstants =
                NSSelectorFromString(@"modelAtURL:key:mpsConstants:");
            SEL compileSelector =
                NSSelectorFromString(@"compileModel:options:qos:error:");
            SEL connectionSelector = NSSelectorFromString(
                @"connectionForLoadingModel:options:");
            if (![(id)_modelClass respondsToSelector:modelWithConstants] ||
                ![_client respondsToSelector:compileSelector] ||
                ![_client respondsToSelector:connectionSelector] ||
                !_cloneMLIR || !_legacyCloneMLIR) {
                if (error) *error = KRWTransportError(
                    20, @"ANE compiler-clone transport unavailable");
                return NO;
            }
        }

        NSURL *support = [[[NSFileManager defaultManager]
            URLsForDirectory:NSApplicationSupportDirectory
                   inDomains:NSUserDomainMask] firstObject];
        _modelDirectory = [support URLByAppendingPathComponent:@"krw-models"
                                                   isDirectory:YES];
        NSError *directoryError = nil;
        if (![[NSFileManager defaultManager]
                createDirectoryAtURL:_modelDirectory
          withIntermediateDirectories:YES attributes:nil
                               error:&directoryError]) {
            if (error) *error = directoryError;
            return NO;
        }
        _heldObjects = [NSMutableArray array];
        [_heldObjects addObject:_client];
        _cleanupQueue = dispatch_queue_create(
            "com.0xjohnny.krw.ane-cleanup", DISPATCH_QUEUE_SERIAL);
        _loadAdmissionLock = [NSLock new];
        _loadAdmissionLock.name = @"com.0xjohnny.krw.ane-load-admission";
        // Dedicated pre-warmed unload queue: the cleanup queue's worker and
        // the main queue both starve while socket setup holds main (the
        // setup reads drain pending unloads -- main-queue tickets can only
        // run on a main thread that is itself waiting in the drain; the
        // 30 s KRWLoadAdmissionTimeout expiry is the +30 s bomb window of
        // panics #11-#14). The queue's worker is spawned here, before the
        // pressure hits, and stays alive for the session.
        _unloadQueue = dispatch_queue_create("krw.unloads",
                                             DISPATCH_QUEUE_SERIAL);
        dispatch_async(_unloadQueue, ^{});  // pre-warm the worker
        _unloadCondition = [NSCondition new];
        _unloadCondition.name = @"com.0xjohnny.krw.ane-unloads";
        _pendingUnloads = 0;
        _unloadFailureCount = 0;
        _lastUnloadFailure = nil;
        _started = YES;
        // beta47 instrument A: install the connection reply hook once, after
        // _client is ready (idempotent -- the statics guard re-entry). The
        // trace is nil until begin arms it, so carrier-prep replies forward
        // silently.
        NSString *hookStatus = [self installReplyHook];
        if (_traceCarrierLifetime) {
            fprintf(stderr, "KRW REPLY HOOK %s\n",
                    hookStatus.UTF8String ?: "?");
        }
        return YES;
    }
}

- (void)performUnloadTicket:(KRWModelUnloadTicket *)ticket {
    @synchronized (ticket) {
        if (ticket.claimed) return;
        ticket.claimed = YES;
    }

    // Suppression: a late carrier store may have smeared this program's
    // driver-side resource field, and every teardown kfree's the smeared
    // field (panic #11). Leak the program instead of unloading: the ticket's
    // objects stay held, the pending counter still decrements so the
    // high-water logic never stalls.
    if (self.suppressUnloads) {
        NSCondition *cond = _unloadCondition;
        [cond lock];
        if (_pendingUnloads != 0) --_pendingUnloads;
        [cond broadcast];
        [cond unlock];
        if (self.unloadTrace) {
            self.unloadTrace(ticket.sequence,
                KRWModelOperationName(ticket.operation), YES, 0, nil);
        }
        return;
    }

    NSCondition *condition = _unloadCondition;
    @autoreleasepool {
        NSError *unloadError = nil;
        uint64_t handleAfter = UINT64_MAX;
        NSString *failure = nil;
        @try {
            @synchronized (self) {
                ((BOOL (*)(id, SEL, id, id, unsigned int,
                           NSError **))objc_msgSend)(
                    _client, _unloadSelector, ticket.model, ticket.options,
                    _qos, &unloadError);
                handleAfter = ((uint64_t (*)(id, SEL))objc_msgSend)(
                    ticket.model, _handleSelector);
                if (_traceCarrierLifetime) {
                    fprintf(stderr,
                        "KRW TRACE unload seq=%lu op=%s handle_after=%llu error=%ld\n",
                        (unsigned long)ticket.sequence,
                        KRWModelOperationName(ticket.operation).UTF8String ?: "?",
                        (unsigned long long)handleAfter,
                        (long)unloadError.code);
                }
                if (handleAfter == 0) {
                    KRWRemoveHeldObject(_heldObjects, ticket.url);
                    KRWRemoveHeldObject(_heldObjects, ticket.model);
                    KRWRemoveHeldObject(_heldObjects, ticket.options);
                    KRWRemoveHeldObject(_heldObjects, ticket.data);
                    [[NSFileManager defaultManager] removeItemAtURL:ticket.url
                                                              error:nil];
                } else {
                    failure = [NSString stringWithFormat:
                        @"unload seq=%lu operation=%@ left handle %llu (%@)",
                        (unsigned long)ticket.sequence,
                        KRWModelOperationName(ticket.operation), handleAfter,
                        KRWErrorChain(unloadError)];
                }
            }
        } @catch (NSException *exception) {
            failure = [NSString stringWithFormat:
                @"unload seq=%lu operation=%@ raised %@",
                (unsigned long)ticket.sequence,
                KRWModelOperationName(ticket.operation),
                exception.description ?: @"unknown exception"];
        } @finally {
            [condition lock];
            if (failure.length) {
                ++_unloadFailureCount;
                _lastUnloadFailure = [failure copy];
            }
            if (_pendingUnloads != 0) --_pendingUnloads;
            [condition broadcast];
            [condition unlock];
            if (self.unloadTrace) {
                self.unloadTrace(ticket.sequence,
                    KRWModelOperationName(ticket.operation), NO, handleAfter,
                    failure);
            }
        }
    }
}

- (KRWModelUnloadTicket *)scheduleUnloadModel:(id)model
                                      options:(NSDictionary *)options
                                         data:(NSData *)data
                                          url:(NSURL *)url
                                     sequence:(NSUInteger)sequence
                                    operation:(KRWModelOperation)operation {
    KRWModelUnloadTicket *ticket = [KRWModelUnloadTicket new];
    ticket.model = model;
    ticket.options = options;
    ticket.data = data;
    ticket.url = url;
    ticket.sequence = sequence;
    ticket.operation = operation;

    NSCondition *condition = _unloadCondition;
    [condition lock];
    ++_pendingUnloads;
    [condition unlock];
    if (self.trace) {
        NSString *opName = KRWModelOperationName(operation);
        self.trace([NSString stringWithFormat:@"KRW TICKET seq=%lu op=%s armed",
            (unsigned long)sequence, opName.UTF8String ?: "?"]);
    }

    // Unobserved callers keep the conservative, device-bounded fallback.
    // A caller that has synchronously observed its exact mapped store may ask
    // for immediate teardown through acknowledgeObservedLoadResult:error:.
    // Dedicated pre-warmed queue (see init): the tickets must run while
    // socket setup holds main, or the setup reads' unload drain stalls for
    // the full 30 s admission timeout (panics #11-#14).
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, KRWUnloadDelayNS),
                   _unloadQueue, ^{
        [self performUnloadTicket:ticket];
    });
    return ticket;
}

- (NSString *)aneClientApiDump {
    // The app-side ANE API surface (private classes): dumped into the chain
    // log at session start so the next run reveals the session-hint API
    // (kANEHintClientSessionStart & co. -- the driver tracks client
    // sessions, and the idle teardown may be session-based).
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSString *label in @[@"_ANEClient", @"_ANEModel"]) {
        Class cls = NSClassFromString(label);
        if (!cls) { [parts addObject:[NSString stringWithFormat:@"%@: <absent>", label]]; continue; }
        for (NSString *scope in @[@"inst", @"cls"]) {
            Method *methods = class_copyMethodList(
                [scope isEqualToString:@"cls"] ? object_getClass(cls) : cls,
                NULL);
            NSMutableArray<NSString *> *names = [NSMutableArray array];
            if (methods) {
                for (Method *m = methods; *m; ++m) {
                    [names addObject:NSStringFromSelector(method_getName(*m))];
                }
                free(methods);
            }
            [names sortUsingSelector:@selector(compare:)];
            [parts addObject:[NSString stringWithFormat:@"%@ %@: %@",
                label, scope, [names componentsJoinedByString:@","]]];
        }
    }
    return [parts componentsJoinedByString:@" | "];
}

- (void)rehintSession {
    // The carrier-prep loads (seq 1-159) run before begin sets the trace
    // block: the first hint fired silently (beta23's log had zero HINT
    // lines) and _sessionHintSent stayed YES. Re-send with the trace live
    // so the log shows the candidate + error -- and the re-send is itself
    // a second chance if the silent one failed. beta25b: the carrier-prep
    // model answers "invalid model" (its program was post-store rejected,
    // handle 0) -- reset the flag afterwards so the NEXT load's hook fires
    // with a fresh model.
    if (!_lastPingedModel) return;
    _sessionHintSent = NO;
    [self sessionHintStartForModel:_lastPingedModel handle:0
                         assetPath:_lastHintPath ?: @""];
    _sessionHintSent = NO;
}

- (NSString *)aneModelReconDump {
    // The client/model ivar surface: the program handles live somewhere in
    // the _ANEClient object (it tracks the loaded programs -- the driver
    // tears them down on idle). Dump the ivars + their object descriptions
    // at the ObjC level: no kernel walk needed to find the handle.
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSString *label in @[@"_ANEClient", @"_ANEModel", @"_ANEProgramForEvaluation"]) {
        Class cls = NSClassFromString(label);
        if (!cls) { [parts addObject:[NSString stringWithFormat:@"%@ <absent>", label]]; continue; }
        Ivar *ivars = class_copyIvarList(cls, NULL);
        id obj;
        if ([label isEqualToString:@"_ANEClient"]) {
            obj = (id)_client;
        } else if ([label isEqualToString:@"_ANEProgramForEvaluation"]) {
            Ivar pIvar = class_getInstanceVariable(object_getClass(_lastPingedModel),
                                                   "_program");
            obj = pIvar ? object_getIvar(_lastPingedModel, pIvar) : nil;
        } else {
            obj = _lastPingedModel;
        }
        NSMutableArray<NSString *> *lines = [NSMutableArray array];
        if (ivars) {
            for (Ivar *iv = ivars; *iv; ++iv) {
                NSString *name = [NSString stringWithUTF8String:ivar_getName(*iv)];
                const char *te = ivar_getTypeEncoding(*iv);
                // Display copy: C++ ivars (std::unordered_map et al) carry
                // hundreds-of-char type encodings that overflow the 2560 B
                // log line (beta40: the program section was truncated away).
                char teShow[48];
                strlcpy(teShow, te, sizeof teShow);
                NSString *type = [NSString stringWithUTF8String:teShow];
                NSString *value = @"?";
                // object_getIvar on a SCALAR ivar reinterprets the raw bits
                // as id -> isKindOfClass: -> objc_msgSend on garbage ->
                // EXC_ARM_PAC_FAIL (Cyanide-2026-12-31-134829: fault on the
                // user-initiated queue, libobjc+Foundation description
                // chain). Only object ivars (@ / #) get object_getIvar;
                // scalars get type+offset, no value read.
                BOOL isObject = te[0] == '@' || te[0] == '#';
                if (obj && !isObject) {
                    // Integer scalars: read the value THROUGH the object
                    // pointer + ivar offset (object_getIvar is objects-only).
                    // The _programHandle/_state values decide whether the
                    // hint's "invalid model" is a zero handle or a dead state.
                    ptrdiff_t off = ivar_getOffset(*iv);
                    const char *base = (const char *)(__bridge void *)obj;
                    char buf[96];
                    if (!strcmp(te, "c") || !strcmp(te, "B")) {
                        char ch; memcpy(&ch, base + off, 1);
                        snprintf(buf, sizeof buf, "scalar(%s)@+%ld=%d", teShow, (long)off, ch);
                    } else if (!strcmp(te, "C") || !strcmp(te, "s") || !strcmp(te, "S")) {
                        long long v; unsigned long long uv;
                        if (te[0] == 'C' || te[0] == 'S') { uv = 0; memcpy(&uv, base + off, 2); v = (long long)uv; }
                        else { v = 0; memcpy(&v, base + off, 2); }
                        snprintf(buf, sizeof buf, "scalar(%s)@+%ld=%lld", teShow, (long)off, v);
                    } else if (!strcmp(te, "i") || !strcmp(te, "I")) {
                        long long v = 0; unsigned long long uv = 0;
                        if (te[0] == 'I') { memcpy(&uv, base + off, 4); v = (long long)uv; }
                        else { memcpy(&v, base + off, 4); }
                        snprintf(buf, sizeof buf, "scalar(%s)@+%ld=%lld", teShow, (long)off, v);
                    } else if (!strcmp(te, "q") || !strcmp(te, "Q")) {
                        long long v = 0; unsigned long long uv = 0;
                        if (te[0] == 'Q') { memcpy(&uv, base + off, 8); v = (long long)uv; }
                        else { memcpy(&v, base + off, 8); }
                        snprintf(buf, sizeof buf, "scalar(%s)@+%ld=%llu", teShow, (long)off, v);
                    } else {
                        snprintf(buf, sizeof buf, "scalar(%s)@+%ld", teShow, (long)off);
                    }
                    value = [NSString stringWithUTF8String:buf];
                } else if (obj) {
                    @try {
                        id v = object_getIvar(obj, *iv);
                        if (v == nil) {
                            value = @"nil";
                        } else if ([v isKindOfClass:NSNumber.class]) {
                            value = [NSString stringWithFormat:@"0x%llx",
                                (unsigned long long)[(NSNumber *)v unsignedLongLongValue]];
                        } else if ([v isKindOfClass:NSString.class]) {
                            // Bounded: strings are the one safe description.
                            NSString *s = [v description];
                            value = s.length > 120 ? [s substringToIndex:120] : s;
                        } else if ([v isKindOfClass:NSArray.class]) {
                            // %s for the class name (const char *) -- same
                            // PAC-fail as the <%@> branch (Cyanide-135752:
                            // crash disasm bl object_getClassName; bl
                            // stringWithFormat:array(%lu) first=%@).
                            value = [NSString stringWithFormat:@"array(%lu) first=%s",
                                (unsigned long)[(NSArray *)v count],
                                object_getClassName([(NSArray *)v firstObject])];
                        } else if ([v isKindOfClass:NSDictionary.class]) {
                            value = [NSString stringWithFormat:@"dict(%lu) keys=%@",
                                (unsigned long)[(NSDictionary *)v count],
                                [[(NSDictionary *)v allKeys] componentsJoinedByString:@","]];
                        } else {
                            // Class name ONLY -- beta26/27 died here:
                            // description on an arbitrary ivar builds the
                            // full string before truncation (a huge buffer
                            // ivar -> OOM/hang -> jetsam, no crash report).
                            // %s, not %@: object_getClassName returns a
                            // const char * -- %@ treats it as an object and
                            // description-garbage PAC-fails (Cyanide-
                            // 135304: crash inside stringWithFormat after
                            // object_getClassName).
                            value = [NSString stringWithFormat:@"<%s>",
                                object_getClassName(v)];
                        }
                    } @catch (__unused NSException *e) { value = @"<ex>"; }
                }
                [lines addObject:[NSString stringWithFormat:@"%@:%@=%@",
                    name, type, value]];
                // Stream per-ivar: beta26 died right here (the whole dump
                // was one emit -- the log couldn't say which ivar killed
                // it). Each line fsyncs, so the last IVAR line before the
                // silence is the culprit.
                if (self.trace) {
                    self.trace([NSString stringWithFormat:@"KRW ANE IVAR %@ %@:%@=%@",
                        label, name, type, value]);
                }
            }
            free(ivars);
        }
        [parts addObject:[NSString stringWithFormat:@"%@ %@", label,
            [lines componentsJoinedByString:@" | "]]];
    }
    // beta38: sessionHintWithModel: validates the model then dispatches to
    // processSessionHint:options:report:error: -- NOT on _ANEClient (the
    // 73-method dump lacks it; beta37 got EX unrecognized selector one
    // level deeper). Find the carrier: the client's real class chain, the
    // public ANEClient, and every class that responds to the selector.
    SEL processSel = NSSelectorFromString(@"processSessionHint:options:report:error:");
    NSMutableString *chain = [NSMutableString stringWithString:@""];
    for (Class c = object_getClass(_client);
         c && c != [NSObject class];
         c = class_getSuperclass(c)) {
        [chain appendString:[NSString stringWithFormat:@"%@ ",
            [NSString stringWithUTF8String:class_getName(c)]]];
    }
    Class publicClient = NSClassFromString(@"ANEClient");
    [parts addObject:[NSString stringWithFormat:@"client chain: %@| ANEClient public: %@ process=%@",
        chain,
        publicClient ? @"yes" : @"absent",
        publicClient && [publicClient instancesRespondToSelector:processSel] ? @"yes" : @"no"]];
    // class_copyClassList is macOS-only (beta38 linker: undefined symbol
    // on iOS libobjc); objc_copyClassNamesForImage is the iOS way, and we
    // know the framework path from the dlopen.
    unsigned int clsCount = 0;
    const char **classNames = objc_copyClassNamesForImage(
        "/System/Library/PrivateFrameworks/AppleNeuralEngine.framework/AppleNeuralEngine",
        &clsCount);
    NSMutableArray<NSString *> *carriers = [NSMutableArray array];
    for (unsigned int i = 0; i < clsCount; ++i) {
        NSString *name = [NSString stringWithUTF8String:classNames[i]];
        Class cls = NSClassFromString(name);
        if (cls && [cls instancesRespondToSelector:processSel]) {
            [carriers addObject:name];
        }
        // NO free(classNames[i]): objc_copyClassNamesForImage hands back
        // internal class-name pointers (class_getName-style), not strdup'd
        // copies -- freeing one is a malloc abort (Cyanide-144935: SIGABRT
        // in libsystem_malloc from Cyanide+0xb1180). Only the array is
        // malloc'd.
    }
    free(classNames);
    [parts addObject:[NSString stringWithFormat:@"processSessionHint carriers(%lu): %@",
        (unsigned long)carriers.count,
        [carriers componentsJoinedByString:@","]]];
    return [parts componentsJoinedByString:@" || "];
}

- (void)keepAlivePing {
    id model = _lastPingedModel;
    if (!model) {
        if (self.trace) self.trace(@"KRW PING start (no model)");
        return;
    }
    if (self.trace) self.trace(@"KRW PING start");
    // programHandle on the model proxy crosses to aned (the unload path
    // reads it through NSSelectorFromString -- a dynamic proxy selector).
    // Synchronous XPC: if the connection's reply-dispatch worker is dead
    // this blocks forever -- the trace pair above/below is how the log tells
    // "never fired" from "fired and blocked" (panic #16 question).
    @try {
        ((uint64_t (*)(id, SEL))objc_msgSend)(model, _handleSelector);
        if (self.trace) self.trace(@"KRW PING done");
    } @catch (NSException *exception) {
        if (self.trace) self.trace([NSString stringWithFormat:@"KRW PING EX %@",
            exception]);
        // The proxy died with its program; the next load replaces it.
    }
}

- (void)sessionHintStartForModel:(id)model handle:(uint64_t)handle
                       assetPath:(NSString *)path {
    if (_sessionHintSent) return;
    _sessionHintSent = YES;
    _lastHintPath = path;
    SEL sel = NSSelectorFromString(
        @"sessionHintWithModel:hint:options:report:error:");
    if (![_client respondsToSelector:sel]) {
        if (self.trace) self.trace(@"KRW HINT no selector");
        return;
    }
    // beta24's trace: a plain NSDictionary as hint: threw
    // -[__NSDictionaryI isEqualToString:] -- the hint parameter is the
    // hint NAME (a string: ANEHintClientSessionStart & co., the kext's
    // hint-type strings), and the ANEClientProgramHandle / ANEClientModelAssetPath
    // values ride in options: (the kext's "skip hint, no value for ..."
    // message names the options keys). ANEClientHints itself is a kext-side
    // class -- absent app-side (beta24's dump found no such class).
    // beta35: the client validates model.programHandle != 0 -- every load
    // is a post-store reject (err=53 by design) so the ivar stays 0 and the
    // hint answers "invalid model". Plant a nonzero handle via object_setIvar
    // (the ivar is a scalar Q: the store writes the raw bits, no retain).
    // If the error changes from "invalid model" to anything else, we are
    // past the client-side gate and the kext is the next question.
    uint64_t hintHandle = handle ? handle : 0x1234;
    Class modelClass = object_getClass(model);
    Ivar handleIvar = class_getInstanceVariable(modelClass, "_programHandle");
    Ivar stateIvar = class_getInstanceVariable(modelClass, "_state");
    Ivar programIvar = class_getInstanceVariable(modelClass, "_program");
    if (handleIvar) {
        object_setIvar(model, handleIvar,
            (__bridge id)(void *)(uintptr_t)hintHandle);
    }
    // beta37: the handle is planted and still code-10 "invalid model" --
    // the check is _program (nil), _state (5), or the model registry.
    // Plant _state=2 (loaded) and a fake non-nil _program (the client
    // itself): the kext takes the handle from options:, not the program
    // object, so a fake program only has to satisfy the user-side nil
    // check. If the error changes, bisect; if not, it's the registry.
    if (stateIvar) {
        object_setIvar(model, stateIvar,
            (__bridge id)(void *)(uintptr_t)2);
    }
    // beta39: the carrier enumeration says processSessionHint: lives on
    // _ANEProgramForEvaluation -- sessionHintWithModel: dispatches it to
    // model.program. beta37's fake was the CLIENT (class _ANEClient ->
    // unrecognized). Plant a fresh _ANEProgramForEvaluation (alloc zeroes
    // the ivars; NSObject's init returns self) so the dispatch lands on a
    // real carrier.
    if (programIvar) {
        // beta41: the LOAD already sets model.program to a real
        // _ANEProgramForEvaluation (the beta40 dump section had real values);
        // alloc/init returned nil (no plant-program trace). Plant the handle
        // on the EXISTING program; only alloc a fresh one as a fallback.
        id program = object_getIvar(model, programIvar);
        if (!program) {
            Class programClass = NSClassFromString(@"_ANEProgramForEvaluation");
            // beta42: alloc/init returned nil twice (no plant-program trace;
            // the class guards init -- it wants a controller). build 41's
            // dump confirms the program's handle ivar is _programHandle (Q).
            // class_createInstance makes a zeroed instance directly (isa set,
            // ivars zero, no init side effects).
            program = programClass ? class_createInstance(programClass, 0) : nil;
        }
        if (program) {
            Ivar progHandleIvar = class_getInstanceVariable(object_getClass(program),
                                                            "_programHandle");
            if (progHandleIvar) {
                object_setIvar(program, progHandleIvar,
                    (__bridge id)(void *)(uintptr_t)hintHandle);
            }
            if (!object_getIvar(model, programIvar)) {
                object_setIvar(model, programIvar, program);
            }
            if (self.trace) {
                self.trace([NSString stringWithFormat:@"KRW HINT plant program=%@ handle=%@",
                    [NSString stringWithUTF8String:class_getName(object_getClass(program))],
                    progHandleIvar ? @"ok" : @"??"]);
            }
        }
    }
    if (self.trace) {
        self.trace([NSString stringWithFormat:@"KRW HINT plant handle=%#llx state=%@ program=%@",
            (unsigned long long)hintHandle,
            stateIvar ? @"ok" : @"??", programIvar ? @"ok" : @"??"]);
    }
    // beta43: the real-handle sweep. The 250 err=53 loads each CREATE a
    // driver-side ANEProgramResource (the orphan/bomb family) -- only the
    // load REPLY is store-rejected, so the user side never learned the
    // handle. The hint's handle lookup is a cheap user->kext call and the
    // miss path is clean (code 63 / underlying=2, no side effects), so the
    // handle space is a driver counter: try 1..0x1000, planting each
    // candidate on the model + program first (the client validates
    // _programHandle != 0), and keep the first non-63. Wall-clock budget
    // guard: the sweep must not eat the +29 s idle window by accident.
    void (^plantCandidate)(uint64_t) = ^(uint64_t h) {
        if (handleIvar) {
            object_setIvar(model, handleIvar,
                (__bridge id)(void *)(uintptr_t)h);
        }
        id prog = programIvar ? object_getIvar(model, programIvar) : nil;
        if (prog) {
            Ivar ph = class_getInstanceVariable(object_getClass(prog),
                                                "_programHandle");
            if (ph) {
                object_setIvar(prog, ph,
                    (__bridge id)(void *)(uintptr_t)h);
            }
        }
    };
    static const uint64_t kHintSweepMax = 0x1000;
    static const double kHintSweepBudgetSeconds = 20.0;
    CFAbsoluteTime sweepStart = CFAbsoluteTimeGetCurrent();
    uint64_t foundHandle = 0;
    NSUInteger sweepTries = 0;
    BOOL sweepAborted = NO;
    // beta46: the USER-SIDE oracle. The kext table lookup needs a kernel
    // walk; the framework does not. KRWHydrateClonedModel already calls
    // [_ANEDeviceController controllerWithProgramHandle:] -- a factory
    // keyed by handle. Sweep 0..0x10000 and check OBJECT IDENTITY across
    // two calls: a cached controller => the handle is real (the program
    // loaded driver-side); a fresh alloc every time => the factory always
    // allocates (one log line says so, the hint sweep below still runs).
    // The handle passed in a register (the hydrate path does exactly
    // objc_msgSend(cls, sel, uint64)).
    Class ctrlClass = NSClassFromString(@"_ANEDeviceController");
    SEL ctrlSel = NSSelectorFromString(@"controllerWithProgramHandle:");
    if (ctrlClass && ctrlSel) {
        id (*ctrlFactory)(id, SEL, uint64_t) =
            (id (*)(id, SEL, uint64_t))objc_msgSend;
        NSUInteger nonNilLogged = 0;
        for (uint64_t cand = 0; cand <= 0x10000; ++cand) {
            if ((cand & 0x3FF) == 0 &&
                CFAbsoluteTimeGetCurrent() - sweepStart > kHintSweepBudgetSeconds) {
                if (self.trace) {
                    self.trace(@"KRW CTRL sweep ABORTED(budget)");
                }
                break;
            }
            id c1 = ctrlFactory(ctrlClass, ctrlSel, cand);
            if (!c1) continue;
            id c2 = ctrlFactory(ctrlClass, ctrlSel, cand);
            BOOL cached = (c2 == c1);
            if (nonNilLogged < 8 && self.trace) {
                self.trace([NSString stringWithFormat:
                    @"KRW CTRL cand=%#llx class=%s cached=%@ same2=%@",
                    (unsigned long long)cand,
                    object_getClassName(c1),
                    cached ? @"YES" : @"no",
                    c2 == c1 ? @"yes" : @"no"]);
            }
            ++nonNilLogged;
            if (cached) {
                foundHandle = cand;
                if (self.trace) {
                    self.trace([NSString stringWithFormat:
                        @"KRW CTRL HIT handle=%#llx class=%s",
                        (unsigned long long)cand, object_getClassName(c1)]);
                }
                break;
            }
        }
        if (self.trace) {
            self.trace([NSString stringWithFormat:@"KRW CTRL sweep done nonNil=%lu found=%@",
                (unsigned long)nonNilLogged,
                foundHandle
                    ? [NSString stringWithFormat:@"%#llx", (unsigned long long)foundHandle]
                    : @"none"]);
        }
    } else if (self.trace) {
        self.trace(@"KRW CTRL no factory class/selector");
    }
    // Once per transport, and only with the trace live: the hint method
    // also fires from the per-load hook, and panic #12 proved the
    // carrier-prep firing runs the sweep SILENTLY (begin sets the trace
    // after carrier prep) -- 4096 probes against a nearly-empty driver,
    // stretching the load sequence into the freeze window (settled line
    // never appeared; the +29 s family-B bomb took pc 0x8d1381c in the
    // ANE kext teardown, x8 = 0xb887368). Sweep at rehint instead: the
    // trace is live there and all carrier-prep programs exist.
    if (!_hintSweepDone && self.trace) {
    _hintSweepDone = YES;
    for (uint64_t cand = 1; cand <= kHintSweepMax; ++cand) {
        if ((cand & 0x3F) == 0 &&
            CFAbsoluteTimeGetCurrent() - sweepStart > kHintSweepBudgetSeconds) {
            sweepAborted = YES;
            break;
        }
        ++sweepTries;
        if ((cand & 0x1FF) == 0 && self.trace) {
            self.trace([NSString stringWithFormat:@"KRW SWEEP ... probe=%#llx",
                (unsigned long long)cand]);
        }
        plantCandidate(cand);
        NSError *sweepError = nil;
        @try {
            ((void (*)(id, SEL, id, id, id, void *, void *))objc_msgSend)(
                _client, sel, model, @"ANEHintClientSessionStart",
                @{@"ANEClientProgramHandle": @(cand),
                  @"ANEClientModelAssetPath": path ?: @""},
                NULL, &sweepError);
        } @catch (NSException *e) {
            if (self.trace) {
                self.trace([NSString stringWithFormat:@"KRW SWEEP handle=%#llx EX %@",
                    (unsigned long long)cand, e]);
            }
            continue;
        }
        if (!sweepError || sweepError.code != 63) {
            foundHandle = cand;
            if (self.trace) {
                self.trace([NSString stringWithFormat:@"KRW SWEEP hit handle=%#llx code=%ld reason=%@",
                    (unsigned long long)cand, (long)(sweepError ? sweepError.code : 0),
                    sweepError.localizedDescription ?: @"-"]);
            }
            break;
        }
    }
    if (self.trace) {
        self.trace([NSString stringWithFormat:@"KRW SWEEP done tries=%lu found=%@%@",
            (unsigned long)sweepTries,
            foundHandle
                ? [NSString stringWithFormat:@"%#llx", (unsigned long long)foundHandle]
                : @"none",
            sweepAborted ? @" ABORTED(budget)" : @""]);
    }
    } // !_hintSweepDone
    if (foundHandle) {
        // Re-plant the winner and let the three normal attempts below run
        // with the full option set (the hit above is the probe; the retry
        // is the real session start).
        hintHandle = foundHandle;
        plantCandidate(foundHandle);
    }
    NSDictionary *hintOptions = @{
        @"ANEClientProgramHandle": @(hintHandle),
        @"ANEClientModelAssetPath": path ?: @"",
    };
    if (self.trace) {
    // beta45: the USED dump moved inside the trace-live gate (beta43/44
    // ran it on EVERY hint call -- ~160 walks of a dict the loads mutate
    // during carrier prep; the settle line then never appeared and the
    // +77 s bomb fired mid-settle). Once, at rehint, with the trace live.
    static BOOL usedDumped = NO;
    if (!usedDumped) {
    usedDumped = YES;
    // beta43b: the load RECORDS. _connectionsUsedForLoadingModels is a
    // dict(1) whose value is the per-connection load tracker -- if it keeps
    // a program record per load, the driver handle is in there verbatim
    // (the reply path that got store-rejected wrote it driver-side first).
    // Dump it with the same scalar/object ivar discipline as the model
    // recon: scalars through obj+offset, objects through object_getIvar,
    // class names via %s only.
    Ivar usedConnsIvar = class_getInstanceVariable(object_getClass(_client),
                                                   "_connectionsUsedForLoadingModels");
    if (usedConnsIvar) {
        @try {
            id used = object_getIvar(_client, usedConnsIvar);
            if ([used isKindOfClass:NSDictionary.class]) {
                for (id key in [(NSDictionary *)used allKeys]) {
                    id val = [(NSDictionary *)used objectForKey:key];
                    if (self.trace) {
                        self.trace([NSString stringWithFormat:@"KRW USED key=<%s> value=<%s>",
                            object_getClassName(key), object_getClassName(val)]);
                    }
                    Ivar *vIv = class_copyIvarList(object_getClass(val), NULL);
                    if (vIv) {
                        for (Ivar *iv = vIv; *iv; ++iv) {
                            NSString *name = [NSString stringWithUTF8String:ivar_getName(*iv)];
                            const char *te = ivar_getTypeEncoding(*iv);
                            char teShow[48];
                            strlcpy(teShow, te, sizeof teShow);
                            NSString *value = @"?";
                            if (te[0] != '@' && te[0] != '#') {
                                ptrdiff_t off = ivar_getOffset(*iv);
                                const char *base = (const char *)(__bridge void *)val;
                                unsigned long long uv = 0;
                                memcpy(&uv, base + off, 8);
                                value = [NSString stringWithFormat:@"scalar(%s)@+%ld=0x%llx",
                                    teShow, (long)off, uv];
                            } else {
                                @try {
                                    id v = object_getIvar(val, *iv);
                                    value = v == nil ? @"nil"
                                        : [NSString stringWithFormat:@"<%s>", object_getClassName(v)];
                                } @catch (__unused NSException *e) { value = @"<ex>"; }
                            }
                            if (self.trace) {
                                self.trace([NSString stringWithFormat:@"KRW USED %@ %@:%@=%@",
                                    [NSString stringWithUTF8String:class_getName(object_getClass(val))],
                                    name, [NSString stringWithUTF8String:teShow], value]);
                            }
                        }
                        free(vIv);
                    }
                }
            }
        } @catch (__unused NSException *e) { /* recon only */ }
    }
    } // usedDumped
    } // trace
    NSArray<NSArray *> *hints = @[
        @[@"ANEHintClientSessionStart", hintOptions],
        @[@"ANEHintClientSessionStart", @{}],
        @[@"ANEHintClientSessionInProgress", hintOptions],
    ];
    for (NSUInteger i = 0; i < hints.count; ++i) {
        NSString *hintName = hints[i][0];
        NSDictionary *opts = hints[i][1];
        NSError *hintError = nil;
        NSString *tag = [NSString stringWithFormat:@"KRW HINT try%lu (%@)",
            (unsigned long)i, hintName];
        if (self.trace) self.trace([tag stringByAppendingString:@" start"]);
        @try {
            ((void (*)(id, SEL, id, id, id, void *, void *))objc_msgSend)(
                _client, sel, model, hintName, opts, NULL, &hintError);
            if (self.trace) {
                // Full NSError: the failureReason/userInfo says WHICH check
                // rejected the model (handle is planted and still "invalid
                // model" -- beta35).
                NSString *detail = hintError
                    ? [NSString stringWithFormat:@"domain=%@ code=%ld reason=%@ userInfo=%@ localized=%@",
                        hintError.domain, (long)hintError.code,
                        hintError.userInfo[NSLocalizedFailureReasonErrorKey] ?: @"-",
                        hintError.userInfo ?: @"-",
                        hintError.localizedDescription]
                    : @"nil";
                self.trace([NSString stringWithFormat:@"%@ done error=%@",
                    tag, detail]);
            }
        } @catch (NSException *e) {
            if (self.trace) {
                self.trace([NSString stringWithFormat:@"%@ EX %@", tag, e]);
            }
        }
    }
}

- (BOOL)acknowledgeObservedLoadResult:(KRWModelLoadResult *)result
                                error:(NSError **)error {
    if (!result) {
        if (error) *error = KRWTransportError(13,
            @"cannot acknowledge a missing ANE load result");
        return NO;
    }
    if (result.programHandle == 0) return YES;
    KRWModelUnloadTicket *ticket = result.unloadTicket;
    if (!ticket) {
        if (error) *error = KRWTransportError(13,
            @"loaded ANE result has no unload ticket");
        return NO;
    }
    dispatch_async(_unloadQueue, ^{
        [self performUnloadTicket:ticket];
    });
    return YES;
}

- (BOOL)drainPendingUnloadsWithTimeout:(NSTimeInterval)timeout
                                 error:(NSError **)error {
    if (!(timeout > 0)) {
        if (error) *error = KRWTransportError(7,
            @"ANE unload drain timeout must be positive");
        return NO;
    }

    NSCondition *condition = nil;
    @synchronized (self) {
        if (!_started) return YES;
        condition = _unloadCondition;
    }
    if (!condition) {
        if (error) *error = KRWTransportError(7,
            @"ANE transport started without unload tracking");
        return NO;
    }

    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    [condition lock];
    while (_pendingUnloads != 0) {
        if (![condition waitUntilDate:deadline] && _pendingUnloads != 0) {
            NSUInteger pending = _pendingUnloads;
            NSUInteger failures = _unloadFailureCount;
            [condition unlock];
            NSString *message = [NSString stringWithFormat:
                @"ANE unload drain timed out with %lu pending and %lu failures",
                (unsigned long)pending, (unsigned long)failures];
            if (error) *error = KRWTransportError(8, message);
            return NO;
        }
    }
    NSUInteger failures = _unloadFailureCount;
    NSString *lastFailure = [_lastUnloadFailure copy];
    [condition unlock];

    if (failures != 0) {
        NSString *message = [NSString stringWithFormat:
            @"ANE unload drain found %lu failed unloads%@%@",
            (unsigned long)failures,
            lastFailure.length ? @": " : @"",
            lastFailure ?: @""];
        if (error) *error = KRWTransportError(9, message);
        return NO;
    }
    return YES;
}

- (BOOL)waitForLoadCapacityWithTimeout:(NSTimeInterval)timeout
                                  error:(NSError **)error {
    NSCondition *condition = nil;
    @synchronized (self) {
        if (!_started) return YES;
        condition = _unloadCondition;
    }
    if (!condition || !(timeout > 0)) {
        if (error) *error = KRWTransportError(10,
            @"ANE load admission is unavailable");
        return NO;
    }

    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeout];
    [condition lock];
    while (_pendingUnloads >= KRWPendingUnloadHighWater &&
           _unloadFailureCount == 0) {
        if (![condition waitUntilDate:deadline] &&
            _pendingUnloads >= KRWPendingUnloadHighWater) {
            NSUInteger pending = _pendingUnloads;
            [condition unlock];
            if (error) *error = KRWTransportError(11,
                [NSString stringWithFormat:
                    @"ANE load admission timed out with %lu pending unloads",
                    (unsigned long)pending]);
            return NO;
        }
    }
    NSUInteger failures = _unloadFailureCount;
    NSString *lastFailure = [_lastUnloadFailure copy];
    [condition unlock];
    if (failures != 0) {
        if (error) *error = KRWTransportError(12,
            [NSString stringWithFormat:
                @"ANE load admission found %lu failed unloads%@%@",
                (unsigned long)failures,
                lastFailure.length ? @": " : @"", lastFailure ?: @""]);
        return NO;
    }
    return YES;
}

- (KRWModelLoadResult *)loadClonedModelData:(NSData *)data
                                   operation:(KRWModelOperation)operation
                                       error:(NSError **)error {
    NSString *operationName = KRWModelOperationName(operation);
    if (!operationName) {
        if (error) *error = KRWTransportError(4, @"invalid model operation");
        return nil;
    }
    NSString *uuid = NSUUID.UUID.UUIDString;
    NSUInteger sequence = ++_sequence;
    NSString *packageName = [NSString stringWithFormat:
        @"%04lu-%@-%@.anepackage", (unsigned long)sequence,
        operationName, uuid];
    NSURL *packageURL = [_modelDirectory
        URLByAppendingPathComponent:packageName isDirectory:YES];
    NSFileManager *fileManager = NSFileManager.defaultManager;
    NSError *setupError = nil;
    if (![fileManager createDirectoryAtURL:packageURL
                withIntermediateDirectories:NO attributes:nil
                                     error:&setupError]) {
        if (error) *error = setupError;
        return nil;
    }

    NSString *architecture = _cloneArchitecture;
    NSString *carrierName = [NSString stringWithFormat:
        @"carrier.%@.espresso.hwx", architecture.uppercaseString];
    NSDictionary *architectureOptions = @{
        @"TargetArchitecture": architecture,
        @"UseExtendedMachoFormat": @YES,
    };
    NSDictionary *compilerPlist = @{
        @"all": architectureOptions,
        architecture: architectureOptions,
    };
    NSData *compilerData = [NSPropertyListSerialization
        dataWithPropertyList:compilerPlist
                      format:NSPropertyListXMLFormat_v1_0
                     options:0 error:&setupError];
    NSData *mlirData = _cloneMLIR;
    NSURL *compilerURL = [packageURL
        URLByAppendingPathComponent:@"compiler_options.plist"];
    NSURL *mlirURL = [packageURL
        URLByAppendingPathComponent:@"main_ANE_region_0_0.bc.mlir"];
    NSURL *carrierURL = [packageURL
        URLByAppendingPathComponent:carrierName];
    BOOL packageReady = compilerData && mlirData &&
        [compilerData writeToURL:compilerURL
                         options:NSDataWritingAtomic error:&setupError] &&
        [mlirData writeToURL:mlirURL
                     options:NSDataWritingAtomic error:&setupError] &&
        [data writeToURL:carrierURL options:NSDataWritingAtomic
                   error:&setupError];
    if (!packageReady) {
        [fileManager removeItemAtURL:packageURL error:nil];
        if (error) *error = setupError ?: KRWTransportError(
            24, @"failed to construct compiler-clone package");
        return nil;
    }

    SEL modelSelector =
        NSSelectorFromString(@"modelAtURL:key:mpsConstants:");
    NSDictionary *compileOptions = @{
        @"kANEFModelType": @"kANEFModelANECIR",
        @"kANEFCompilerOptionsFilenameKey": @"compiler_options.plist",
        @"kANEFNetPlistFilenameKey": @"main_ANE_region_0_0.bc.mlir",
        @"kANEFTargetArchitectureKey": architecture,
        @"kANEFRetainModelsWithoutSourceURLKey": @YES,
    };
    SEL compileSelector =
        NSSelectorFromString(@"compileModel:options:qos:error:");
    NSArray<NSData *> *dialects = _cloneDialectResolved ?
        @[_cloneMLIR] : @[_cloneMLIR, _legacyCloneMLIR];
    NSError *compileError = nil;
    id compileModel = nil;
    NSString *compiledInput = nil;
    for (NSUInteger dialect = 0; dialect < dialects.count; ++dialect) {
        NSData *candidate = dialects[dialect];
        if (dialect != 0 &&
            ![candidate writeToURL:mlirURL options:NSDataWritingAtomic
                             error:&compileError]) {
            break;
        }
        NSString *compileKey = [NSString stringWithFormat:
            @"krw-%@-clone-compile-%lu-%@", architecture,
            (unsigned long)dialect, uuid];
        NSString *constantsKey = [NSString stringWithFormat:
            @"krw-%@-clone-constants", architecture];
        compileModel = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
            (id)_modelClass, modelSelector, packageURL, compileKey,
            constantsKey);
        if (!compileModel) {
            compileError = KRWTransportError(
                25, @"failed to create compiler-clone model");
            continue;
        }
        compileError = nil;
        BOOL compiled = ((BOOL (*)(id, SEL, id, NSDictionary *,
                                   unsigned int, NSError **))objc_msgSend)(
            _client, compileSelector, compileModel, compileOptions, _qos,
            &compileError);
        NSDictionary *attributes =
            KRWSafeValue(compileModel, @"modelAttributes");
        id compiledInputObject = attributes[@"CompiledInputSourceFileName"];
        compiledInput = [compiledInputObject isKindOfClass:NSURL.class]
            ? [(NSURL *)compiledInputObject path]
            : ([compiledInputObject isKindOfClass:NSString.class]
                ? compiledInputObject : nil);
        if (compiled && compiledInput.length != 0) {
            _cloneMLIR = candidate;
            _cloneDialectResolved = YES;
            break;
        }
        compiledInput = nil;
    }
    if (compiledInput.length == 0) {
        [fileManager removeItemAtURL:packageURL error:nil];
        if (error) *error = compileError ?: KRWTransportError(
            26, @"ANE compiler did not return a clone path");
        return nil;
    }

    NSString *cloneDirectory =
        [compiledInput stringByDeletingLastPathComponent];
    NSString *clonedCarrierPath = [cloneDirectory
        stringByAppendingPathComponent:carrierName];
    NSURL *clonedCarrierURL =
        [NSURL fileURLWithPath:clonedCarrierPath isDirectory:NO];
    NSString *loadKey = [NSString stringWithFormat:
        @"krw-%@-clone-load-%@", architecture, uuid];
    NSString *constantsKey = [NSString stringWithFormat:
        @"krw-%@-clone-constants", architecture];
    id model = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
        (id)_modelClass, modelSelector, clonedCarrierURL, loadKey,
        constantsKey);
    if (!model || ![model respondsToSelector:_handleSelector]) {
        [fileManager removeItemAtURL:packageURL error:nil];
        if (error) *error = KRWTransportError(
            27, @"failed to construct cloned ANE carrier model");
        return nil;
    }

    NSDictionary *options = @{
        @"kANEFModelType": @"kANEFModelPreCompiled",
        @"kANEFPerformanceStatsMask": @2,
    };
    SEL connectionSelector = NSSelectorFromString(
        @"connectionForLoadingModel:options:");
    id loadConnection = ((id (*)(id, SEL, id, id))objc_msgSend)(
        _client, connectionSelector, model, options);
    if (!loadConnection) {
        [fileManager removeItemAtURL:packageURL error:nil];
        if (error) *error = KRWTransportError(
            28, @"failed to select aned connection for cloned carrier");
        return nil;
    }

    [_heldObjects addObjectsFromArray:@[packageURL, model, options, data]];
    _lastPingedModel = model;
    NSError *loadError = nil;
    NSException *caught = nil;
    uint64_t programHandle = 0;
    uint32_t numInputs = 0;
    uint32_t numOutputs = 0;
    BOOL loaded = NO;
    // The clone route used to load exactly once. The larger H12 read
    // carrier can be refused with an ANE createProgramInstance resource
    // error while zero-carrier programs are still inside their post-load
    // unload window, so retry the same clone after a short delay.
    for (NSUInteger attempt = 1;
         attempt <= KRWLoadRetryLimit; ++attempt) {
        loadError = nil;
        caught = nil;
        programHandle = 0;
        numInputs = 0;
        numOutputs = 0;
        loaded = KRWDirectLoadClonedModel(
            loadConnection, model, options, _qos, &loadError, &caught,
            &programHandle, &numInputs, &numOutputs);
        if (loaded || caught ||
            !KRWIsTransientResourceError(loadError) ||
            attempt == KRWLoadRetryLimit) {
            break;
        }
        usleep(KRWLoadRetryDelayUS);
    }
    KRWModelLoadResult *result = [KRWModelLoadResult new];
    result.loaded = loaded;
    result.exceptionRaised = caught != nil;
    result.loadError = loadError;
    result.errorChain = caught ? caught.description :
        KRWErrorChain(loadError);
    result.programHandle = programHandle;
    result.numInputs = numInputs;
    result.numOutputs = numOutputs;
    // Chain-log load trace (beta21b: no TICKET/HINT lines and PING "no
    // model" -- every load seems to report programHandle 0; this says
    // loaded/handle/error per load on the fsync-durable log).
    if (self.trace) {
        self.trace([NSString stringWithFormat:
            @"KRW LOAD seq=%lu op=%s loaded=%d handle=%llu err=%ld ex=%d",
            (unsigned long)sequence, operationName.UTF8String ?: "?",
            result.loaded, (unsigned long long)programHandle,
            (long)loadError.code, result.exceptionRaised]);
    }
    if (_traceCarrierLifetime) {
        fprintf(stderr,
            "KRW TRACE clone seq=%lu op=%s loaded=%d handle=%llu error=%ld\n",
            (unsigned long)sequence, operationName.UTF8String ?: "?",
            loaded, (unsigned long long)programHandle,
            (long)loadError.code);
    }

    NSArray *loadObjects = @[packageURL, model, options, data];
    // The ping model + session hint register REGARDLESS of the handle:
    // err=53 (post-store reject, stage 4) is the expected redirect-geometry
    // outcome -- the store landed, the program exists driver-side, the
    // handle reads 0. Gating them on handle != 0 (beta21b/22) meant the
    // ping never had a model and the hint never fired.
    _lastPingedModel = model;
    [self sessionHintStartForModel:model handle:programHandle
                         assetPath:packageURL.path];
    if (programHandle != 0) {
        result.unloadTicket = [self scheduleUnloadModel:model
            options:options data:data url:packageURL sequence:sequence
            operation:operation];
    } else {
        for (id object in loadObjects) {
            KRWRemoveHeldObject(_heldObjects, object);
        }
        [fileManager removeItemAtURL:packageURL error:nil];
    }
    return result;
}

- (KRWModelLoadResult *)loadModelData:(NSData *)data
                            operation:(KRWModelOperation)operation
                                error:(NSError **)error {
    NSString *operationName = KRWModelOperationName(operation);
    if (!data.length || !operationName) {
        if (error) *error = KRWTransportError(
            4, @"empty model or invalid operation");
        return nil;
    }

    NSLock *admissionLock = nil;
    BOOL stopAfterObservedRead = NO;
    @synchronized (self) {
        if (!_started) {
            if (error) {
                *error = KRWTransportError(
                    3, @"ANE transport used before target initialization");
            }
            return nil;
        }
        admissionLock = _loadAdmissionLock;
        stopAfterObservedRead = _stopReadRetriesAfterObservedStore &&
            operation == KRWModelOperationRead;
    }
    if (!admissionLock) {
        if (error) *error = KRWTransportError(10,
            @"ANE load admission lock is unavailable");
        return nil;
    }
    [admissionLock lock];
    @try {
        /* During socket setup, the read carrier can exhaust its retries if
         * earlier setup stores are still unloading. Drain them before this
         * read. Other load paths keep their normal admission policy. */
        if (stopAfterObservedRead) {
            BOOL drained = [self
                drainPendingUnloadsWithTimeout:KRWLoadAdmissionTimeout
                                         error:error];
            if (!drained) return nil;
        }
        if (![self waitForLoadCapacityWithTimeout:KRWLoadAdmissionTimeout
                                             error:error]) return nil;
        @synchronized (self) {
            if (_useCloneTransport) {
                return [self loadClonedModelData:data operation:operation
                                           error:error];
            }

            NSString *uuid = NSUUID.UUID.UUIDString;
            NSString *filename = [NSString stringWithFormat:
                @"%04lu-%@-%@.hwx", (unsigned long)++_sequence,
                operationName, uuid];
            NSURL *url = [_modelDirectory
                URLByAppendingPathComponent:filename];
            NSError *writeError = nil;
            if (![data writeToURL:url options:0 error:&writeError]) {
                if (error) *error = writeError;
                return nil;
            }

            NSString *key = [NSString stringWithFormat:@"krw-%@", uuid];
            id model = ((id (*)(id, SEL, id, id))objc_msgSend)(
                (id)_modelClass, _modelSelector, url, key);
            if (!model || ![model respondsToSelector:_handleSelector]) {
                if (error) *error = KRWTransportError(
                    5, @"_ANEModel creation failed");
                return nil;
            }
            uint64_t preHandle = ((uint64_t (*)(id, SEL))objc_msgSend)(
                model, _handleSelector);
            if (preHandle != 0) {
                if (error) *error = KRWTransportError(
                    6, @"new model has a nonzero handle");
                return nil;
            }

            NSDictionary *options = @{
                @"kANEFModelType": @"kANEFModelPreCompiled",
                @"kANEFPerformanceStatsMask": @2,
            };

            // Retain every object through the private call and the delayed
            // unload. A completed malformed model is unloaded only after its
            // mapped-store visibility window; rejected models are released
            // immediately below.
            [_heldObjects addObjectsFromArray:@[url, model, options, data]];

            NSError *loadError = nil;
            BOOL loaded = NO;
            NSException *caught = nil;
            for (NSUInteger attempt = 1;
                 attempt <= KRWLoadRetryLimit; ++attempt) {
                loadError = nil;
                caught = nil;
                @try {
                    loaded = ((BOOL (*)(id, SEL, id, id, unsigned int,
                                        NSError **))objc_msgSend)(
                        _client, _loadSelector, model, options, _qos,
                        &loadError);
                } @catch (NSException *exception) {
                    caught = exception;
                }
                // Socket setup accepts this failure only after its own
                // copyout and exact relay-restore checks. A second ANE load
                // cannot improve a store that already reached the relay.
                if (stopAfterObservedRead &&
                    KRWIsReadPostStoreReject(loadError)) {
                    break;
                }
                if (loaded || caught ||
                    !KRWIsTransientResourceError(loadError) ||
                    attempt == KRWLoadRetryLimit) {
                    break;
                }
                usleep(KRWLoadRetryDelayUS);
            }
            KRWModelLoadResult *result = [KRWModelLoadResult new];
            result.loaded = loaded;
            result.exceptionRaised = caught != nil;
            result.loadError = loadError;
            result.errorChain = caught ? caught.description :
                KRWErrorChain(loadError);
            if (!caught) {
                result.programHandle =
                    ((uint64_t (*)(id, SEL))objc_msgSend)(
                        model, _handleSelector);
                if ([model respondsToSelector:_inputsSelector]) {
                    result.numInputs =
                        ((uint32_t (*)(id, SEL))objc_msgSend)(
                            model, _inputsSelector);
                }
                if ([model respondsToSelector:_outputsSelector]) {
            result.numOutputs =
                        ((uint32_t (*)(id, SEL))objc_msgSend)(
                            model, _outputsSelector);
                }
            }
            if (self.trace) {
                NSString *opName = KRWModelOperationName(operation);
                self.trace([NSString stringWithFormat:
                    @"KRW LOAD seq=%lu op=%s loaded=%d handle=%llu err=%ld ex=%d",
                    (unsigned long)_sequence, opName.UTF8String ?: "?",
                    result.loaded,
                    (unsigned long long)result.programHandle,
                    (long)result.loadError.code, result.exceptionRaised]);
            }
            if (_traceCarrierLifetime) {
                fprintf(stderr,
                    "KRW TRACE direct seq=%lu op=%s loaded=%d handle=%llu error=%ld\n",
                    (unsigned long)_sequence, operationName.UTF8String ?: "?",
                    result.loaded,
                    (unsigned long long)result.programHandle,
                    (long)result.loadError.code);
            }
            NSArray *loadObjects = @[url, model, options, data];
            // Ping model + session hint regardless of the handle (post-store
            // reject: the store landed, handle reads 0 -- beta22's LOAD
            // trace showed every load at loaded=0 handle=0 err=53).
            _lastPingedModel = model;
            [self sessionHintStartForModel:model
                                     handle:result.programHandle
                                  assetPath:url.path];
            if (result.programHandle != 0) {
                result.unloadTicket = [self scheduleUnloadModel:model
                    options:options data:data url:url sequence:_sequence
                    operation:operation];
            } else {
                for (id object in loadObjects) {
                    KRWRemoveHeldObject(_heldObjects, object);
                }
                [[NSFileManager defaultManager] removeItemAtURL:url
                                                           error:nil];
            }
            if (_cloneOnDirectFailure && !_useCloneTransport &&
                !result.loaded && !result.exceptionRaised &&
                result.programHandle == 0) {
                // This is the hardware-proven M1 sequence: the first direct
                // max carrier is refused before program creation, after which
                // every later carrier is loaded through the prepared clone.
                _useCloneTransport = YES;
                fprintf(stderr,
                    "KRW TRANSPORT direct-first clone fallback engages (op=%s)\n",
                    operationName.UTF8String ?: "?");
                return [self loadClonedModelData:data operation:operation
                                           error:error];
            }
            return result;
        }
    } @finally {
        [admissionLock unlock];
    }
}

@end
