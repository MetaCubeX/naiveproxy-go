#include "gurl_adapter.h"
#include "reference_io.h"
#include "url/scheme_host_port.h"

#include <atomic>
#include <climits>
#include <concepts>
#include <set>
#include <type_traits>

#define UNSAFE_TODO(...) __VA_ARGS__
namespace base {
template <typename Char>
size_t FindFirstNonASCII(std::basic_string_view<Char> s) {
  size_t i = 0;
  while (i < s.size() && static_cast<unsigned>(s[i]) <= 0x7f) ++i;
  return i;
}
template <typename Char>
bool IsStringASCII(std::basic_string_view<Char> s) {
  return FindFirstNonASCII(s) == s.size();
}
}

#include "methods_identity.h"

// C++20 equivalent of std::ranges::contains in scheme_host_port.cc.
template <class Range, class Value>
bool Contains(const Range& range, const Value& value) {
  return std::find(range.begin(), range.end(), value) != range.end();
}
#define NOTREACHED() std::abort()
#include "methods_scheme_host_port.h"

static void WriteAbsoluteOrigin(const GURL& input) {
  url::SchemeHostPort tuple(input);
  put_string(tuple.Serialize());
  if (!tuple.IsValid()) {
    put_string("");
    return;
  }
  std::string origin = tuple.scheme() + "://" + tuple.host() +
                       ":" + std::to_string(tuple.port());
  origin += input.ComponentStringView(input.parsed_.path);
  put_string(origin);
}

int main() {
  using namespace url;
  AddStandardScheme("quic", SCHEME_WITH_HOST_PORT_AND_USER_INFORMATION);
  AddStandardScheme("socks", SCHEME_WITH_HOST_PORT_AND_USER_INFORMATION);
  AddStandardScheme("redir", SCHEME_WITH_HOST_AND_PORT);
  const GURL root("https://proxy.test:8443/");
  std::string s;
  while (read_string(s)) {
    const GURL url(s);
    WriteAbsoluteOrigin(url);
    put_string(url.HostNoBracketsPiece());
    std::u16string username, password;
    GetIdentityFromURL(url, &username, &password);
    put_string(base::UTF16ToUTF8(username));
    put_string(base::UTF16ToUTF8(password));
    put_string(base::UTF16ToUTF8(base::UTF8ToUTF16(s)));
    GURL::Replacements remove_auth;
    remove_auth.ClearUsername();
    remove_auth.ClearPassword();
    const GURL url_no_auth = url.ReplaceComponents(remove_auth);
    put_string(url_no_auth.is_valid() ? url_no_auth.spec_ : "");
    put_string(url_no_auth.GetWithEmptyPath().spec_);
    put_string(url.GetAsReferrer().spec_);
    RawCanonOutput<256> host;
    CanonHostInfo info;
    CanonicalizeSpecialHostVerbose(s, Component(s), host, info);
    put_string(info.family == CanonHostInfo::BROKEN ? "" : host.view());

    GURL result = root.Resolve(s);
    if (!result.is_valid() || result.host().empty() ||
        result.EffectiveIntPort() < 0) {
      put_string("");
      put_string("");
      put_string("");
      put_string("");
      continue;
    }
    std::string request = std::string(result.scheme()) + "://" +
                          std::string(result.host()) + ":" +
                          std::to_string(result.EffectiveIntPort());
    const auto& parsed = result.parsed_;
    request += result.ComponentStringView(parsed.path);
    if (parsed.query.is_valid()) {
      request += '?';
      request += parsed.query.AsViewOn(result.spec_);
    }
    put_string(request);
    put_string(result.ExtractFileName());
    put_string(result.spec_);
    put_string(result.PathForRequestPiece());
  }
}
