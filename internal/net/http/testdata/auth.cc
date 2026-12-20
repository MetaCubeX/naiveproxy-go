// Drive the original HTTP auth cache and first CONNECT response handlers.
#include "auth_adapters.h"

using namespace net;

namespace {
url::SchemeHostPort origin(unsigned id) {
  return {uint16_t((id & 4) ? 8443 : 443), (id & 2) ? "http" : "https",
          (id & 1) ? "other.test" : "proxy.test"};
}

void challenge(std::string_view data) {
  const unsigned flags = uint8_t(data[0]);
  const unsigned disabled = uint8_t(data[1]);
  const auto proxy = origin(0);
  HttpAuthCache cache(flags & 64);
  if (flags & 8) {
    cache.Add(proxy, HttpAuth::AUTH_PROXY, "", HttpAuth::AUTH_SCHEME_BASIC, {},
              "Basic", AuthCredentials(u"user%20", u"p:ass"), "/");
  }
  GURL target{origin(flags), bool(flags & 16)};
  auto factory = HttpAuthHandlerFactory::CreateDefault();
  HttpAuthController auth(HttpAuth::AUTH_PROXY, target, {1}, &cache,
                          factory.get(), nullptr);
  for (unsigned i = 0; i < 3; ++i)
    if (disabled & (1u << i))
      auth.DisableAuthScheme(HttpAuth::Scheme(i));
  HttpRequestInfo request;
  put_string(std::to_string(auth.MaybeGenerateAuthToken(&request, {}, {})));
  HttpRequestHeaders headers;
  if (auth.HaveAuth()) auth.AddAuthorizationHeader(&headers);
  put_string(headers.ToString());

  // A different job may replace the previously selected credentials.
  if (flags & 32) {
    cache.Add(proxy, HttpAuth::AUTH_PROXY, "", HttpAuth::AUTH_SCHEME_BASIC, {},
              "Basic", AuthCredentials(u"new", u"value"), "/");
  }
  HttpResponseInfo response;
  response.headers.reset(new HttpResponseHeaders);
  response.headers->Parse(HttpUtil::AssembleRawHeaders(data.substr(2)));
  put_string(std::to_string(
      ProxyClientSocket::HandleProxyAuthChallenge(&auth, &response, {})));
  put_string(auth.HaveAuth() ? "1" : "0");
  auto* entry = cache.Lookup(proxy, HttpAuth::AUTH_PROXY, "",
                             HttpAuth::AUTH_SCHEME_BASIC, {});
  put_string(entry ? base::UTF16ToUTF8(entry->credentials().username()) : "");
  put_string(entry ? std::to_string(entry->IncrementNonceCount()) : "");
  const auto& info = response.auth_challenge;
  put_string(info && info->is_proxy ? "1" : "0");
  put_string(info ? info->challenger.scheme() : "");
  put_string(info ? info->challenger.host : "");
  put_string(info ? std::to_string(info->challenger.port) : "");
  put_string(info ? info->scheme : "");
  put_string(info ? info->realm : "");
  put_string(info ? info->path : "");
  put_string(info ? info->challenge : "");
}

void cache_operations(std::string_view data) {
  HttpAuthCache cache(data[0]);
  data.remove_prefix(1);
  while (!data.empty()) {
    const auto addr = origin(data[1]);
    const auto target = HttpAuth::Target(data[2] & 1);
    NetworkAnonymizationKey key{uint8_t(uint8_t(data[2]) >> 1)};
    const std::string realm(1, data[3]);
    const auto scheme = HttpAuth::Scheme(data[4]);
    AuthCredentials credentials(std::u16string(1, data[5]), u"pass");
    const std::string text(1, data[5]);
    const auto dir = std::to_string(uint8_t(data[6]) >> 2);
    const std::string paths[] = {"", "/", "/" + dir + "/file",
                                 "/" + dir + "/sub/file"};
    const auto& path = paths[data[6] & 3];
    HttpAuthCache::Entry* e = nullptr;
    bool ok = false;
    switch (data[0]) {
      case 0:
        e = cache.Add(addr, target, realm, scheme, key, text, credentials, path);
        break;
      case 1:
        e = cache.Lookup(addr, target, realm, scheme, key);
        break;
      case 2:
        e = cache.LookupByPath(addr, target, key, path);
        break;
      case 3:
        ok = cache.Remove(addr, target, realm, scheme, key, credentials);
        break;
      case 4:
        ok = cache.UpdateStaleChallenge(addr, target, realm, scheme, key, text);
        break;
      default:
        std::abort();
    }
    put_string(std::to_string(cache.GetEntriesSizeForTesting()));
    put_string(ok ? "1" : "0");
    put_string(e ? e->auth_challenge() : "");
    put_string(e ? base::UTF16ToUTF8(e->credentials().username()) : "");
    put_string(e ? e->realm() : "");
    put_string(e ? std::to_string(e->IncrementNonceCount()) : "");
    data.remove_prefix(7);
  }
}
}  // namespace

int main() {
  std::string input;
  while (read_string(input)) {
    auto data = std::string_view(input).substr(1);
    if (input[0]) cache_operations(data);
    else challenge(data);
  }
}
