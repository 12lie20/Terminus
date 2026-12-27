#import "krw.h"
#import "transport.h"

NS_ASSUME_NONNULL_BEGIN

@interface KRWContext : NSObject

@property(nonatomic, readonly) uint64_t slide;
@property(nonatomic, readonly) uint64_t runtimeKernelBase;
@property(nonatomic, readonly) uint64_t scratchAddress;
@property(nonatomic, readonly, getter=isReady) BOOL ready;
@property(nonatomic, readonly, copy) NSString *lastError;

- (instancetype)initWithLogger:(nullable krw_log_block_t)logger;
- (BOOL)initializeWithError:(NSError **)error;

@end

// Methods used by the serialized C API. They stay out of krw.h so callers
// cannot accidentally bypass krw_init/krw_kreadbuf/krw_kwritebuf locking.
@interface KRWContext (InternalAPI)

@property(nonatomic, readwrite, getter=isReady) BOOL ready;
@property(nonatomic, readonly, getter=isUniversalPrimitiveActive)
    BOOL universalPrimitiveActive;

- (BOOL)activateUniversalPrimitiveWithError:(NSError **)error;
- (BOOL)teardownWithError:(NSError **)error;
- (BOOL)readAtAddress:(uint64_t)address
               output:(void *)output
                 size:(size_t)size
                error:(NSError **)error;
- (BOOL)writeAtAddress:(uint64_t)address
                 input:(const void *)input
                  size:(size_t)size
                 error:(NSError **)error;
- (BOOL)beginBulkReadSessionWithError:(NSError **)error;
- (BOOL)observedWrite64AtAddress:(uint64_t)address
                           value:(uint64_t)value
                           error:(NSError **)error;
- (BOOL)write64MaxAtAddress:(uint64_t)address
                       value:(uint64_t)value
                  loadResult:(KRWModelLoadResult * _Nullable * _Nullable)loadResult
                       error:(NSError **)error;
- (BOOL)write64ExactAtAddress:(uint64_t)address
                         value:(uint64_t)value
                         error:(NSError **)error;
- (BOOL)supportsStableSocketCarrier;
- (BOOL)endBulkReadSessionWithError:(NSError **)error;
- (BOOL)isBulkReadSessionActive;
- (BOOL)quiesceTransportWithTimeout:(NSTimeInterval)timeout
                              error:(NSError **)error;

@end

NS_ASSUME_NONNULL_END
