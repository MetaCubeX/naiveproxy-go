// URL entry points shared by the Chromium URL and Naive schedule peers.
// methods_gurl.h is extracted from the pinned url/gurl.cc.
#pragma once

#include <memory>
#include <optional>

#include "url/third_party/mozilla/url_parse.h"
#include "url/url_canon.h"
#include "url/url_canon_internal.h"
#include "url/url_canon_stdstring.h"
#include "url/url_constants.h"
#include "url/url_features.h"
#include "url/url_util.h"

struct GURL {
  std::string spec_;
  bool is_valid_ = false;
  std::optional<bool> is_http_or_https_cache_;
  url::Parsed parsed_;
  std::unique_ptr<GURL> inner_url_;

  using Replacements = url::Replacements<char>;

  GURL() = default;
  GURL(const GURL& other);
  GURL(GURL&& other) noexcept;
  explicit GURL(std::string_view url_string);
  GURL(std::string_view s, const url::Parsed& parsed, bool valid)
      : spec_(s), is_valid_(valid), parsed_(parsed) {}
  template <typename T, typename CharT = typename T::value_type>
  void InitCanonical(T input_spec, bool trim_path_end);

  bool has_username() const { return parsed_.username.is_valid(); }
  bool has_password() const { return parsed_.password.is_valid(); }
  std::string GetUsername() const { return ComponentString(parsed_.username); }
  std::string GetPassword() const { return ComponentString(parsed_.password); }
  bool has_ref() const { return parsed_.ref.is_valid(); }
  bool is_valid() const { return is_valid_; }
  std::string_view scheme() const { return ComponentStringView(parsed_.scheme); }
  std::string_view host() const { return ComponentStringView(parsed_.host); }
  bool SchemeIsFileSystem() const { return SchemeIs(url::kFileSystemScheme); }
  std::string_view ParsedSpecView() const { return spec_; }
  std::string_view ComponentStringView(const url::Component& c) const {
    if (c.is_empty()) return {};
    return c.AsViewOn(spec_);
  }
  std::string ComponentString(const url::Component& c) const {
    return std::string(ComponentStringView(c));
  }

  GURL Resolve(std::string_view relative) const;
  GURL ReplaceComponents(const Replacements& replacements) const;
  void ProcessFileSystemURLAfterReplaceComponents();
  GURL GetAsReferrer() const;
  GURL GetWithEmptyPath() const;
  bool IsStandard() const;
  bool SchemeIs(std::string_view lower_ascii_scheme) const;
  int IntPort() const;
  int EffectiveIntPort() const;
  std::string ExtractFileName() const;
  std::string_view PathForRequestPiece() const;
  std::string_view HostNoBracketsPiece() const;
};

#include "methods_gurl.h"
