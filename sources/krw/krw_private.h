#import "krw.h"

NS_ASSUME_NONNULL_BEGIN

/// Internal operations used by the bundled RemoteCall demo. These calls
/// expose carrier-specific state and are not part of the stable KRW API.
/// External users should use only `krw_kreadbuf` and `krw_kwritebuf`.
FOUNDATION_EXPORT int krw_kread_bulk_session_begin(void);
FOUNDATION_EXPORT int krw_kread_bulk_session_end(void);
FOUNDATION_EXPORT int krw_kwrite64_observed(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_kmax64(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_kwrite64_exact(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_transport_quiesce(uint32_t timeout_ms);

NS_ASSUME_NONNULL_END
