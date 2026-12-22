"""Compare TLS client state order, dispatch, outgoing transitions and extension IDs."""

import re

from tools import ROOT

from . import BORINGSSL, git

port = ROOT / "internal/boringssl/ssl"


def check(repo):
    go = {}
    for path in sorted(port.glob("*.go")):
        if path.stem.endswith("_test"):
            continue
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(
            r"^func (?:\([^)]+\) )?(\w+)\([^\n]*\{(?:[^\n]*\}$|.*?^\})",
            text,
            re.MULTILINE | re.DOTALL,
        ):
            go.setdefault(match[1], []).append((path.name, match[0]))

    check_client(repo, go, "handshake_client", 12)
    check_client(repo, go, "tls13_client", 13)
    check_extensions(repo)


def src(repo, unit):
    code = git(repo, "show", f"{BORINGSSL}:ssl/{unit}.cc").decode()
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", code, flags=re.DOTALL)


def normalized(name):
    return name.replace("_", "").lower()


def check_client(repo, go, unit, version):
    cpp = src(repo, unit)
    go_states = (port / f"{unit}.go").read_text(encoding="utf-8")
    prefix = "state13" if version == 13 else "state"
    registry = re.search(r"enum (?:ssl_)?client_hs_state_t \{(.*?)\};", cpp, re.DOTALL)[
        1
    ]
    states = re.findall(r"state_(\w+)", registry)
    target = re.search(r"const \(\s*" + prefix + r"[A-Z].*?\n\)", go_states, re.DOTALL)[
        0
    ]
    translated = re.findall(r"\b" + prefix + r"([A-Z]\w*)\b", target)
    mapping = dict(zip(states, translated))
    if list(map(normalized, states)) != list(map(normalized, translated)):
        raise SystemExit(f"{unit}: enum order differs from {prefix}")

    dispatch = dict(re.findall(r"case state_(\w+):\s*ret = (do_\w+)\(hs\);", cpp))
    entry = "tls13ClientHandshake" if version == 13 else "clientHandshake"
    handlers = dict(
        re.findall(
            r"case " + prefix + r"(\w+):\s*wait, err = h\.(\w+)\(\)", go[entry][0][1]
        )
    )
    if set(dispatch) != set(states[:-1]) or set(handlers) != set(translated[:-1]):
        raise SystemExit(f"{unit}: incomplete client dispatch")
    edges = retries = 0
    for state, original in dispatch.items():
        name = handlers[mapping[state]]
        methods = [normalized(original)]
        if version == 13:
            methods.append(normalized(original) + "tls13")
        if normalized(name) not in methods:
            raise SystemExit(f"{unit}: {original} mapped to {name}")
        body = re.search(
            r"^static enum ssl_hs_wait_t " + original + r"\([^;{}]*\) \{(.*?)^\}",
            cpp,
            re.MULTILINE | re.DOTALL,
        )
        if not body or name not in go:
            raise SystemExit(f"{unit}: missing {original} or {name}")
        _, code = go[name][0]
        # Only the certificate callbacks suspend and retry a client state in
        # this build. The other upstream self-loops need DTLS or a signing key.
        c_retry = [
            (mapping[target], normalized(wait))
            for target, wait in re.findall(
                r"hs->(?:tls13_)?state = state_(\w+);\s*"
                r"return ssl_hs_(certificate_verify|x509_lookup);",
                body[1],
            )
        ]
        lhs = r"h\.tls13State" if version == 13 else r"h\.state"
        assign = lhs + r" = " + prefix + r"([A-Z]\w+)"
        g_retry = [
            (target, normalized(wait))
            for target, wait in re.findall(
                rf"(?:{assign}\s+)?return hs(CertificateVerify|X509Lookup), nil", code
            )
        ]
        if c_retry != g_retry:
            raise SystemExit(f"{unit}: {original}: retries {c_retry} vs {g_retry}")
        c_next = {
            mapping[s]
            for s in re.findall(r"hs->(?:tls13_)?state = state_(\w+)", body[1])
            if s != state
        }
        g_states = re.findall(assign, code)
        if g_states.count(mapping[state]) != len(c_retry):
            raise SystemExit(f"{unit}: {original}: unexpected self-transition")
        g_next = set(g_states) - {mapping[state]}
        if c_next != g_next:
            raise SystemExit(f"{unit}: {original}: transitions {c_next} vs {g_next}")
        edges += len(c_next)
        retries += len(c_retry)
    print(
        f"{unit}.cc  {len(states)} states, {len(dispatch)} handlers, {edges} outgoing edges, "
        f"{retries} callback retries"
    )


def check_extensions(repo):
    header = git(repo, "show", BORINGSSL + ":include/openssl/tls1.h").decode()
    values = dict(
        re.findall(
            r"^#define (TLSEXT_TYPE_\w+)\s+(0x[0-9a-fA-F]+|\d+)$", header, re.MULTILINE
        )
    )
    table = re.search(
        r"kExtensions\[\] = \{(.*?)^\};",
        src(repo, "extensions"),
        re.MULTILINE | re.DOTALL,
    )[1]
    names = re.findall(r"\bTLSEXT_TYPE_\w+", table)
    header_go = (port / "tls1.go").read_text(encoding="utf-8")
    values_go = dict(
        re.findall(r"^\s*(ext\w+)\s+uint16\s*=\s*(\w+)", header_go, re.MULTILINE)
    )
    file = (port / "extensions.go").read_text(encoding="utf-8")
    table_go = re.search(
        r"var extensions = \[\.\.\.\]tlsExtension\{(.*?)^\}",
        file,
        re.MULTILINE | re.DOTALL,
    )[1]
    names_go = re.findall(r"^\s*\{(ext\w+),", table_go, re.MULTILINE)
    if [int(values[n], 0) for n in names] != [int(values_go[n], 0) for n in names_go]:
        raise SystemExit("extension IDs or permutation indices differ")
    print(f"extensions.cc  {len(names)} extension IDs in original order")
