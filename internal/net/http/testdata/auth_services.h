// Declarations needed by the extracted auth methods. The only possible SSLInfo
// is empty, and the portable build installs no default-credential providers.
#pragma once
namespace net {
class HttpAuthPreferences {
 public:
  bool basic_over_http_enabled() const { std::abort(); }
  bool IsAllowedToUseAllHttpAuthSchemes(const url::SchemeHostPort&) const { std::abort(); }
  const std::set<std::string>* allowed_schemes() const { std::abort(); }
};
class X509Certificate {};
class SSLInfo {
 public:
  bool is_valid() const { return false; }
  scoped_refptr<X509Certificate> cert;
};
namespace x509_util {
inline void GetTLSServerEndPointChannelBinding(const X509Certificate&, std::string*) {
  std::abort();
}
}  // namespace x509_util
inline bool ServerCertMatches(const X509Certificate*,const X509Certificate*) {
  std::abort();
}
class HttpAuthNtlmMechanism {
 public:
  explicit HttpAuthNtlmMechanism(const HttpAuthPreferences*) {}
  bool NeedsIdentity() const;
  bool AllowsExplicitCredentials() const;
  HttpAuth::AuthorizationResult ParseChallenge(HttpAuthChallengeTokenizer*);
 private:
  bool first_token_sent_ = false;
  std::string challenge_token_;
};
inline HttpAuth::AuthorizationResult ParseLaterRoundChallenge(
    HttpAuth::Scheme, HttpAuthChallengeTokenizer*, std::string*, std::string*) {
  std::abort();
}
inline void GetIdentityFromURL(const GURL&, std::u16string*, std::u16string*) {
  std::abort();
}
inline std::string ErrorToString(int) { return {}; }
struct HttpRequestInfo {};
struct HttpResponseInfo {
  scoped_refptr<HttpResponseHeaders> headers;
  SSLInfo ssl_info;
  std::optional<AuthChallengeInfo> auth_challenge;
};
class HttpAuthController;
struct ProxyClientSocket {
  static int HandleProxyAuthChallenge(HttpAuthController*, HttpResponseInfo*,
                                      const NetLogWithSource&);
};
}  // namespace net
