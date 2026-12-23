package ssl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

type helloSocket struct {
	net.Conn
	output bytes.Buffer
}

func (c *helloSocket) Close() error                { return nil }
func (c *helloSocket) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *helloSocket) Write(p []byte) (int, error) { return c.output.Write(p) }

func (c *helloSocket) LocalAddr() net.Addr  { return nil }
func (c *helloSocket) RemoteAddr() net.Addr { return nil }
func (c *helloSocket) WriteAsync(p []byte, _ func(int, error)) (int, error) {
	return c.Write(p)
}

func firstTCPFlight(t *testing.T, client *ClientContext, name string, http11, noAES, permute bool, minVersion, maxVersion uint16, echList []byte) []byte {
	t.Helper()
	ctx := context.Background()
	defaults := clientSSLContext
	if defaults.NoAESHardware != noAES {
		defaults = newSSLContext(noAES)
	}
	socket := new(helloSocket)
	cfg := client.testSocketConfig(http11)
	cfg.ECHConfigList = echList
	s := newSSLClientSocket(client, nil, base.HostPortPair{Host: name, Port: 443}, cfg)
	opts, err := s.init(ctx, defaults)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.PermuteExtensions || opts.SetMinProtoVersion(minVersion) != nil || opts.SetMaxProtoVersion(maxVersion) != nil {
		t.Fatal("unexpected SSL options")
	}
	opts.PermuteExtensions = permute
	s.ssl.SetBIO(ctx, socket)
	s.ssl.SetConnectState()
	if err := s.ssl.Handshake(); err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
	return socket.output.Bytes()
}

func firstQUICFlight(t *testing.T, client *ClientContext, name string, noAES, permute bool, echList []byte) []byte {
	t.Helper()
	cfg := client.testQUICConfig(map[string]struct{}{name: {}})
	if cfg.TLS.NoAESHardware != noAES {
		// The upstream test harness overrides the hardware choice before
		// SSL_CTX_new, so rebuild both cipher lists on the alternate path.
		cfg.TLS = core.CreateClientSSLCtx(cfg.TLS.EnableEarlyData, noAES)
		ConfigureCertificateCompression(cfg.TLS)
	}
	rec := new(quicRecording)
	h, options, _ := initQUICHandshake(t, cfg, name, GetQUICSSLConfig(client.sslConfigService, client.getEchMode(name), echList), rec)
	defer h.Close()
	if !options.PermuteExtensions {
		t.Fatal("QUICHE did not enable extension permutation")
	}
	options.PermuteExtensions = permute
	h.AdvanceHandshake()
	if err := rec.session.Err(); err != nil {
		t.Fatal(err)
	}
	return rec.flight[bssl.EncryptionInitial]
}

func isGREASE(id uint16) bool { return byte(id) == byte(id>>8) && id&15 == 10 }

func normalizedHello(t *testing.T, data []byte, quic, permute, ech bool) []byte {
	t.Helper()
	require := func(ok bool) {
		t.Helper()
		if !ok {
			t.Fatal("malformed ClientHello")
		}
	}
	var cbs, body, sid, ciphers, compression, exts bs.CBS
	cbs.Init(data)
	var typ byte
	var version uint16
	if !quic {
		var record bs.CBS
		require(cbs.GetU8(&typ) && typ == 22 && cbs.GetU16(&version) && version == 0x301 && cbs.GetU16LengthPrefixed(&record) && cbs.Len() == 0)
		cbs = record
	}
	require(cbs.GetU8(&typ) && typ == 1 && cbs.GetU24LengthPrefixed(&body) && cbs.Len() == 0)
	require(body.GetU16(&version) && version == 0x303 && body.Skip(32) && body.GetU8LengthPrefixed(&sid) &&
		body.GetU16LengthPrefixed(&ciphers) && body.GetU8LengthPrefixed(&compression) && compression.MemEqual([]byte{0}) &&
		body.GetU16LengthPrefixed(&exts) && body.Len() == 0)
	canonical := []byte{byte(sid.Len())}
	for ciphers.Len() != 0 {
		var id uint16
		require(ciphers.GetU16(&id))
		if isGREASE(id) {
			id = 0x0a0a
		}
		canonical = binary.BigEndian.AppendUint16(canonical, id)
	}
	canonical = append(canonical, 0, 0)
	var list [][]byte
	var greaseGroup, greaseExt, greaseKeyShare uint16
	for exts.Len() != 0 {
		var id uint16
		var payload bs.CBS
		require(exts.GetU16(&id) && exts.GetU16LengthPrefixed(&payload))
		d := bytes.Clone(payload.Data())
		switch {
		case isGREASE(id):
			if greaseExt == 0 {
				require(len(list) == 0)
				greaseExt = id
				id = 0x0a0a
			} else {
				require(exts.Len() == 0 && id != greaseExt)
				id = 0x1a1a
			}
		case id == 10 || id == 13 || id == 43:
			offset := 2
			if id == 43 {
				offset = 1
			}
			require(len(d) >= offset+2)
			first := binary.BigEndian.Uint16(d[offset:])
			if isGREASE(first) {
				if id == 10 {
					greaseGroup = first
				}
				binary.BigEndian.PutUint16(d[offset:], 0x0a0a)
			}
		case id == 51:
			var shares bs.CBS
			require(payload.GetU16LengthPrefixed(&shares) && payload.Len() == 0)
			d = nil
			for shares.Len() != 0 {
				var gid uint16
				var key bs.CBS
				require(shares.GetU16(&gid) && shares.GetU16LengthPrefixed(&key))
				if isGREASE(gid) {
					greaseKeyShare = gid
					gid = 0x0a0a
					require(key.MemEqual([]byte{0}))
				} else {
					require(key.Len() >= 32 && !bytes.Equal(key.Data(), make([]byte, key.Len())))
				}
				d = binary.BigEndian.AppendUint16(d, gid)
				d = binary.BigEndian.AppendUint16(d, uint16(key.Len()))
			}
		case id == 0xfe0d:
			var form, configID uint8
			var kdf, aead uint16
			var enc, ciphertext bs.CBS
			require(payload.GetU8(&form) && form == 0 && payload.GetU16(&kdf) && kdf == 1 && payload.GetU16(&aead) &&
				payload.GetU8(&configID) && payload.GetU16LengthPrefixed(&enc) && enc.Len() == 32 && payload.GetU16LengthPrefixed(&ciphertext) && payload.Len() == 0)
			require(ciphertext.Len()%32 == 16)
			if ech {
				// Only GREASE randomizes the config ID and payload length.
				d = binary.BigEndian.AppendUint16(d[:6], uint16(ciphertext.Len()))
			} else {
				require(ciphertext.Len() >= 144 && ciphertext.Len() <= 240)
				d = d[:5]
			}
		case id == 57:
			// QUIC transport parameters are supplied by QUICHE and checked separately.
			require(quic && len(d) > 0)
			d = nil
		}
		serialized := binary.BigEndian.AppendUint16(nil, id)
		serialized = binary.BigEndian.AppendUint16(serialized, uint16(len(d)))
		list = append(list, append(serialized, d...))
	}
	if greaseKeyShare != 0 {
		require(greaseKeyShare == greaseGroup)
	}
	if permute {
		sort.Slice(list, func(i, j int) bool { return bytes.Compare(list[i], list[j]) < 0 })
	}
	for _, ext := range list {
		canonical = append(canonical, ext...)
	}
	return canonical
}

func TestNaiveClientHello(t *testing.T) {
	// Hashes of the normalized ClientHellos captured from v154.0.8037.49-5
	// connecting to proxy.example. No public or private random values are fixed.
	for _, tc := range []struct {
		file, digest string
		quic         bool
	}{
		{"ref.hello", "5f655454ce2596622853c01cc5367914f461123f8b2cac7ce5fc5d397fd4e6f7", false}, {"ref.h3hello", "2d257b73fd083e4292eed702a08fabfa3450e369d8abc08732297bdba3c32baf", true},
	} {
		t.Run(tc.file, func(t *testing.T) {
			var captured []byte
			if dir := os.Getenv("NAIVE_TLS_CAPTURE_DIR"); dir != "" {
				raw, err := os.ReadFile(filepath.Join(dir, tc.file))
				if err != nil {
					t.Fatal(err)
				}
				captured = normalizedHello(t, raw, tc.quic, true, false)
			}
			client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
			for i := 0; i < 16; i++ {
				var flight []byte
				switch {
				case tc.quic:
					flight = firstQUICFlight(t, client, "proxy.example", false, true, nil)
				case aead.HasAESHardware():
					raw := new(helloSocket)
					_, err := client.Connect(context.Background(), raw, "proxy.example", 443)
					if !errors.Is(err, io.ErrUnexpectedEOF) || !errors.Is(err, base.ERR_CONNECTION_CLOSED) {
						t.Fatalf("server closed before ServerHello: %v", err)
					}
					flight = raw.output.Bytes()
				default:
					// The reference capture comes from an AES-capable target.
					flight = firstTCPFlight(t, client, "proxy.example", false, false, true, bssl.TLS12, bssl.TLS13, nil)
				}
				got := normalizedHello(t, flight, tc.quic, true, false)
				if captured != nil && !bytes.Equal(captured, got) {
					t.Fatalf("capture %x\nGo %x", captured, got)
				}
				if digest := fmt.Sprintf("%x", sha256.Sum256(got)); digest != tc.digest {
					t.Fatalf("canonical digest %s", digest)
				}
			}
		})
	}
}

func TestBoringSSLClientHello(t *testing.T) {
	path := referenceDir(t)
	context := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	for _, mode := range []string{"http/1.1", "h2", "h3"} {
		quic := mode == "h3"
		for _, aes := range []int{0, 1} {
			for _, permute := range []int{0, 1} {
				for _, v := range [][2]int{{12, 12}, {12, 13}, {13, 13}} {
					if quic && v[0] == 12 {
						continue
					}
					for _, name := range []string{"proxy.example", "127.0.0.1"} {
						var flight []byte
						if quic {
							flight = firstQUICFlight(t, context, name, aes == 0, permute != 0, nil)
						} else {
							flight = firstTCPFlight(t, context, name, mode == "http/1.1", aes == 0, permute != 0,
								0x300+uint16(v[0]-9), 0x300+uint16(v[1]-9), nil)
						}

						sni := "proxy.example"
						if name == "127.0.0.1" {
							sni = "-"
						}
						cmd := exec.Command(filepath.Join(path, "handshake"), mode, strconv.Itoa(aes), strconv.Itoa(permute), strconv.Itoa(v[0]), strconv.Itoa(v[1]), sni)
						cmd.Stdin = bytes.NewReader(context.SelectAllTrustAnchorIDs())
						cmd.Stderr = os.Stderr
						data, err := cmd.Output()
						if err != nil {
							t.Fatal(err)
						}
						ref := normalizedHello(t, data, quic, permute != 0, false)
						if mode == "http/1.1" && sni == "proxy.example" && v == [2]int{12, 13} && permute != 0 {
							if digest := fmt.Sprintf("%x", sha256.Sum256(ref)); digest != requiredHTTP11Digest(aes != 0) {
								t.Fatalf("BoringSSL HTTP/1.1 AES=%d canonical digest %s", aes, digest)
							}
						}
						got := normalizedHello(t, flight, quic, permute != 0, false)
						if !bytes.Equal(ref, got) {
							t.Fatalf("%v\nBoringSSL %x\nGo %x", cmd.Args, ref, got)
						}
					}
				}
			}
		}
	}
}

func TestBoringSSLECHClientHello(t *testing.T) {
	path := referenceDir(t)
	client := NewClientContext(NewNaiveConfigServiceWithECHMode(base.EchStrict), nil, NewClientSessionCache())
	// X25519 public key from RFC 9180 A.1.1, AES-256-GCM then ChaCha20,
	// maximum_name_length 64 and public_name "cover.example".
	list, err := hex.DecodeString("0044fe0d00400700200020" +
		"3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d" +
		"00080001000200010003400d636f7665722e6578616d706c650000")
	if err != nil {
		t.Fatal(err)
	}
	const name = "private.example"
	for _, mode := range []string{"h2", "h3"} {
		quic := mode == "h3"
		for _, aes := range []int{0, 1} {
			var flight []byte
			min := "12"
			if quic {
				min = "13"
				flight = firstQUICFlight(t, client, name, aes == 0, false, list)
			} else {
				flight = firstTCPFlight(t, client, name, false, aes == 0, false, bssl.TLS12, bssl.TLS13, list)
			}
			if bytes.Contains(flight, []byte(name)) || !bytes.Contains(flight, []byte("cover.example")) {
				t.Fatal("incorrect ClientHelloOuter server name")
			}
			cmd := exec.Command(filepath.Join(path, "handshake"), mode, strconv.Itoa(aes), "0", min, "13", name, strconv.Itoa(len(list)))
			cmd.Stdin = io.MultiReader(bytes.NewReader(list), bytes.NewReader(client.SelectAllTrustAnchorIDs()))
			cmd.Stderr = os.Stderr
			data, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			ref := normalizedHello(t, data, quic, false, true)
			got := normalizedHello(t, flight, quic, false, true)
			if !bytes.Equal(ref, got) {
				t.Fatalf("%v\nBoringSSL %x\nGo %x", cmd.Args, ref, got)
			}
		}
	}
}

// Normalized BoringSSL ClientHellos from the pinned handshake.cc harness
// for http/1.1, with and without AES acceleration. Neither advertises ALPS.
func requiredHTTP11Digest(hasAES bool) string {
	if hasAES {
		return "6242c03e4f734f6ad33682dc2459669f3864a419ff8627921cc8cee15830a2d8"
	}
	return "762d95031b1ff746bae9a64979602624c9c04896e8386c03ac0fce1b8769753c"
}

func TestHTTP11RequiredClientHello(t *testing.T) {
	want := requiredHTTP11Digest(aead.HasAESHardware())
	client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	raw := new(helloSocket)
	_, err := client.ConnectWithHTTP11(context.Background(), raw, "proxy.example", 443, true)
	if !errors.Is(err, io.ErrUnexpectedEOF) || !errors.Is(err, base.ERR_CONNECTION_CLOSED) {
		t.Fatalf("server closed before ServerHello: %v", err)
	}
	hello := normalizedHello(t, raw.output.Bytes(), false, true, false)
	if digest := fmt.Sprintf("%x", sha256.Sum256(hello)); digest != want {
		t.Fatalf("HTTP/1.1 ClientHello digest %s", digest)
	}
}
