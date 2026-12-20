// Test-only host types used to compile the pinned HttpAuthCache, handlers and
// controller. The driver supplies canonical URLs and synthetic partition keys.
#pragma once
#include "adapters.h"
#include <list>
#include <map>
#include <memory>
#include <set>
#include <tuple>
#include <utility>

#define BUILDFLAG(...) 0
#define DCHECK_IS_ON() 0
#define FRIEND_TEST_ALL_PREFIXES(...)
#define THREAD_CHECKER(...)
#define DCHECK_CALLED_ON_VALID_THREAD(...)
#define DCHECK_NE(...) DCHECK(0)
#define DLOG(...) DCHECK(0)
#define VLOG(...) DCHECK(0)
template <class T> using raw_ptr = T*;
template <class T> struct raw_ref {
  explicit raw_ref(T& v) : p(&v) {}
  T& operator*() const { return *p; }
  T* p;
};
template <class T> class scoped_refptr : public std::shared_ptr<T> {
 public:
  using std::shared_ptr<T>::shared_ptr;
};
namespace url {
inline constexpr char kHttpScheme[] = "http";
struct SchemeHostPort {
  uint16_t port = 0;
  std::string scheme_value;
  std::string host;
  auto operator<=>(const SchemeHostPort&) const = default;
  const std::string& scheme() const { return scheme_value; }
  friend std::ostream& operator<<(std::ostream& out, const SchemeHostPort& v) {
    return out << v.scheme_value << "://" << v.host << ":" << v.port;
  }
};
}  // namespace url
struct GURL : url::SchemeHostPort {
  bool embedded = false;
  std::string GetPath() const { return "/"; }
  bool has_username() const { return embedded; }
};

namespace base {
template <class T> class RefCounted {};
template <class T> class RepeatingCallback;
template <class T> std::unique_ptr<T> WrapUnique(T* p) { return std::unique_ptr<T>(p); }
struct DictValue {};
using Time = uint64_t;
using TimeTicks = uint64_t;
struct Clock {
  static const Clock* GetInstance() { static Clock c; return &c; }
  TimeTicks NowTicks() const { return ++ticks; }
  Time Now() const { return ticks; }
  mutable TimeTicks ticks = 0;
};
using TickClock = Clock;
using DefaultClock = Clock;
using DefaultTickClock = Clock;
struct Callback {
  void Reset() {}
  void Run(int) { std::abort(); }
};
template <class... Args> Callback BindOnce(Args...) { return {}; }
template <class T> T* Unretained(T* p) { return p; }
// Authentication fixtures contain only ASCII; the URL tests cover Unicode.
std::string UTF16ToUTF8(const std::u16string& v) {
  return {v.begin(), v.end()};
}
std::string Base64Encode(std::string_view v) {
  std::string out(modp_b64_encode_data_len(v.size()), '\0');
  modp_b64_encode_data(out.data(), v.data(), v.size());
  return out;
}
}  // namespace base

namespace net {
using CompletionOnceCallback = base::Callback;
struct NetworkAnonymizationKey {
  uint8_t key = 0;
  auto operator<=>(const NetworkAnonymizationKey&) const = default;
};
enum NetErrors {
  OK = 0, ERR_IO_PENDING = -1, ERR_INVALID_HANDLE = -5,
  ERR_PROXY_AUTH_UNSUPPORTED = -115, ERR_PROXY_AUTH_REQUESTED = -127,
  ERR_INVALID_RESPONSE = -320, ERR_INVALID_AUTH_CREDENTIALS = -338,
  ERR_UNSUPPORTED_AUTH_SCHEME = -339, ERR_MISSING_AUTH_CREDENTIALS = -341,
  ERR_UNEXPECTED_SECURITY_LIBRARY_STATUS = -342,
  ERR_MISCONFIGURED_AUTH_ENVIRONMENT = -343,
  ERR_UNDOCUMENTED_SECURITY_LIBRARY_STATUS = -344
};
enum class NetLogEventType {
  AUTH_HANDLER_INIT, AUTH_GENERATE_TOKEN, AUTH_HANDLE_CHALLENGE
};
struct NetLogWithSource {
  int source() const { return 0; }
  void BeginEvent(NetLogEventType) {}
  void EndEvent(NetLogEventType) {}
  void EndEventWithNetErrorCode(NetLogEventType, int) {}
  void BeginEventReferencingSource(NetLogEventType, int) {}
};
}  // namespace net
#include "auth_methods.h"

namespace net {
HttpAuthController::~HttpAuthController() = default;
void HttpAuthController::BindToCallingNetLog(const NetLogWithSource&) {}
void HttpAuthController::HistogramAuthEvent(AuthEvent) {}
void HttpAuthController::OnGenerateAuthTokenDone(int) { std::abort(); }
// These schemes can be chosen for a 407, but Naive never requests a token
// for them or resumes the transaction with interactive credentials.
std::string HttpAuthHandlerDigest::DynamicNonceGenerator::GenerateNonce() const {
  std::abort();
}
int HttpAuthHandlerDigest::GenerateAuthTokenImpl(const AuthCredentials*,
    const HttpRequestInfo*, CompletionOnceCallback, std::string*) { std::abort(); }
int HttpAuthHandlerNTLM::GenerateAuthTokenImpl(const AuthCredentials*,
    const HttpRequestInfo*, CompletionOnceCallback, std::string*) { std::abort(); }
}  // namespace net
