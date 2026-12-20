"""HTTP proxy authentication code linked by the C++ differential test."""

from tools.upstream import source


def methods(repo, take, strip):
    def header(name):
        return strip(source(repo, "net/http/http_auth" + name + ".h"))

    # Extract the client path. Omit NetLog callbacks, cache browsing-data
    # APIs, interactive restarts and generation of second-round credentials.
    pieces = [
        strip(source(repo, "net/base/auth.h")),
        strip(source(repo, "net/base/auth.cc")),
        header("_scheme"),
        header(""),
        header("_cache"),
        take(
            "http_auth_cache.cc",
            (19, 80), (99, 224), (245, 306), (335, 349), (376, 448),
        ),
        '#include "auth_services.h"',
        header("_handler"),
        header("_handler_factory"),
        header("_handler_basic"),
        header("_handler_digest"),
        header("_handler_ntlm"),
        take(
            "http_auth_controller.h",
            (25, 37), (48, 139), (152, 152), (141, 150), (154, 269),
        ),
        "namespace net {",
        take("http_auth_handler.cc", (19, 38), (46, 103), (108, 109)),
        take("http_auth_handler_basic.cc", (62, 143)),
        take(
            "http_auth_handler_digest.cc",
            (60, 64), (92, 131), (152, 190), (210, 301),
        ),
        take("http_auth_multi_round_parse.cc", (15, 36)),
        take("http_auth_ntlm_mechanism.cc", (92, 112)),
        take("http_auth_handler_ntlm.cc", (14, 36)),
        take("http_auth_handler_ntlm_portable.cc", (15, 55), (67, 72)),
        take(
            "http_auth_handler_factory.cc",
            (36, 36), (60, 240), (252, 266), (280, 288),
        ),
        take("http_auth.cc", (29, 167)),
        take(
            "http_auth_controller.cc",
            (87, 104), (126, 347), (392, 586), (651, 664),
        ),
        take("proxy_client_socket.cc", (48, 59)),
        "}",
    ]
    # C++20 spelling of the registry's std::ranges::contains.
    return "\n".join(pieces).replace(
        "std::ranges::contains(kDefaultAuthSchemes, scheme)",
        "std::ranges::find(kDefaultAuthSchemes, scheme) != kDefaultAuthSchemes.end()",
    )
