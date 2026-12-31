#import <Foundation/Foundation.h>
#import "target.h"

NS_ASSUME_NONNULL_BEGIN

// Identifies the model behavior that the transport must account for. Read
// models have a different retry rule during socket-carrier setup because a
// rejected load can still complete its mapped store.
typedef NS_ENUM(NSUInteger, KRWModelOperation) {
    KRWModelOperationZero,
    KRWModelOperationMaximum,
    KRWModelOperationExactWrite,
    KRWModelOperationRead,
};

@interface KRWModelLoadResult : NSObject
@property(nonatomic) BOOL loaded;
@property(nonatomic) BOOL exceptionRaised;
@property(nonatomic) uint64_t programHandle;
@property(nonatomic) uint32_t numInputs;
@property(nonatomic) uint32_t numOutputs;
@property(nonatomic, copy) NSString *errorChain;
@property(nonatomic, strong, nullable) NSError *loadError;
@end

@interface KRWTransport : NSObject

- (BOOL)startForTarget:(const KRWTarget *)target error:(NSError **)error;
- (nullable KRWModelLoadResult *)loadModelData:(NSData *)data
                                     operation:(KRWModelOperation)operation
                                         error:(NSError **)error;
- (BOOL)acknowledgeObservedLoadResult:(KRWModelLoadResult *)result
                                error:(NSError **)error;
- (void)setStopReadRetriesAfterObservedStore:(BOOL)enabled;
- (BOOL)drainPendingUnloadsWithTimeout:(NSTimeInterval)timeout
                                 error:(NSError **)error;
// Lock-free XPC-level keep-alive: a programHandle read on the most recent
// model proxy crosses to aned and resets its idle timer without touching
// the transport lock (panic #11/#12: the repair's load hung holding the
// lock, aned idled ~30 s, the driver tore the client's programs down and
// kfree'd the smeared resource field).
- (void)keepAlivePing;
// _ANEClient/_ANEModel method dump for the chain log (session-hint API
// reconnaissance).
- (NSString *)aneClientApiDump;

// Panic #11: a late carrier store smears a loaded program's driver-side
// resource field; every teardown then kfree's the smeared field (kfree of a
// static __DATA pointer on aned). Once the first app-side repair is
// observed, the bulk layer sets suppressUnloads and the transport leaks
// programs instead of unloading them. unloadTrace reports every unload
// decision to the chain log.
@property(nonatomic, assign) volatile BOOL suppressUnloads;
// Generic one-line trace (chain log): the hint/ping/ticket lifecycle lines
// ride this, same emit path as unloadTrace.
@property(nonatomic, copy, nullable) void (^trace)(NSString *line);
// Session-hint start for the first loaded program (the driver tracks client
// sessions -- ANEClientHintsUserClient / kANEHintClientSessionStart -- and
// the idle teardown of the smeared ANEProgramResource field is
// session-guardable).
- (void)sessionHintStartForModel:(id)model handle:(uint64_t)handle
                       assetPath:(NSString *)path;
// Re-send the session hint with the trace block live (the carrier-prep
// hint fired silently before begin ran).
- (void)rehintSession;
// _ANEClient/_ANEModel ivar dump (the program handles live in the client
// object -- ObjC-level recon for the hint).
- (NSString *)aneModelReconDump;

@property(nonatomic, copy, nullable) void (^unloadTrace)(
    NSUInteger sequence, NSString *operationName, BOOL suppressed,
    uint64_t handleAfter, NSString *failure);

@end

NS_ASSUME_NONNULL_END
