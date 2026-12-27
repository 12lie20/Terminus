#import "krw.h"

NS_ASSUME_NONNULL_BEGIN

/// Internal operations used by the bundled RemoteCall demo. These calls
/// expose carrier-specific state and are not part of the stable KRW API.
/// External users should use only `krw_kreadbuf` and `krw_kwritebuf`.
/// Optional acceleration for the bundled demo. The public buffer API does not
/// require a bulk session. A session temporarily redirects one kernel
/// statistics cache so a long read-heavy operation can reuse it. Begin and end
/// must run as a matched pair.
FOUNDATION_EXPORT int krw_kread_bulk_session_begin(void);
FOUNDATION_EXPORT int krw_kread_bulk_session_end(void);
/// Writes one aligned 8-byte value while a bulk session observes the result.
FOUNDATION_EXPORT int krw_kwrite64_observed(uint64_t kaddr, uint64_t value);
/// Atomically stores max(current, value) in one aligned 8-byte kernel word.
FOUNDATION_EXPORT int krw_kmax64(uint64_t kaddr, uint64_t value);
/// Stores one exact aligned 8-byte value with the selected carrier.
FOUNDATION_EXPORT int krw_kwrite64_exact(uint64_t kaddr, uint64_t value);
/// Waits at most `timeout_ms` milliseconds for pending ANE unloads to finish.
FOUNDATION_EXPORT int krw_transport_quiesce(uint32_t timeout_ms);

NS_ASSUME_NONNULL_END
