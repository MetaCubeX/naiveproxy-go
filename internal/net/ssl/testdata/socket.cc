// Test-only compatibility types for Chromium's original socket functions.
// tools/upstream/reference/tls.py extracts the function bodies to socket.inc from
// the pinned Git commit. SSL_read, SSL_write, and SSL_peek use BoringSSL.
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <type_traits>
#include <vector>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); \
    ERR_print_errors_fp(stderr); std::exit(1); } } while (0)
#define CHECK_EQ(a,b) CHECK((a) == (b))
#define CHECK_LE(a,b) CHECK((a) <= (b))
#define CHECK_GE(a,b) CHECK((a) >= (b))
#define CHECK_LT(a,b) CHECK((a) < (b))
#define CHECK_NE(a,b) CHECK((a) != (b))
#define DCHECK CHECK
#define DCHECK_EQ CHECK_EQ
#define DCHECK_NE CHECK_NE
#define DCHECK_IS_ON() 0
#define NOTREACHED() CHECK(false)
#define LOG(...) std::cerr
#define PLOG(...) std::cerr
#define DCHECK_CALLED_ON_VALID_SEQUENCE(...)
#define UMA_HISTOGRAM_ENUMERATION(...)
#define FROM_HERE 0

enum {
  OK = 0,
#define NET_ERROR(name, value) ERR_##name = value,
#include "net_error_list.h"
#undef NET_ERROR
};
constexpr int kCapacity = 17 * 1024, kTrafficAnnotation = 0;
constexpr int kSSLClientSocketNoPendingResult = 1, STATE_HANDSHAKE = 1;
using Bytes = std::vector<uint8_t>;

namespace base {
struct Location {
  Location(int) {}
  const char *file_name() const { return __FILE__; }
  int line_number() const { return __LINE__; }
};
template <class T> struct span {
  T *p = nullptr;
  size_t n = 0;
  span() = default;
  span(T *q, size_t length) : p(q), n(length) {}
  template <class U> span(span<U> v) : p(v.p), n(v.n) {}
  T *data() const { return p; }
  size_t size() const { return n; }
  bool empty() const { return n == 0; }
  span first(size_t count) const { CHECK_LE(count,n); return {p,count}; }
  span subspan(size_t start, size_t count) const {
    CHECK_LE(start+count,n);
    return {p+start,count};
  }
  span subspan(size_t start) const { return subspan(start,n-start); }
  void copy_prefix_from(span<const uint8_t> src) {
    CHECK_LE(src.size(),n);
    std::memcpy(p,src.data(),src.size());
  }
};
template <class T, class V> T checked_cast(V v) { return static_cast<T>(v); }
template <class T, class... A> auto MakeRefCounted(A... args) {
  return std::make_shared<T>(args...);
}
template <class T> struct WeakPtr {
  T *p;
  T *get() const { return p; }
  explicit operator bool() const { return p != nullptr; }
};
template <class T> struct Factory {
  T *p;
  WeakPtr<T> GetWeakPtr() { return {p}; }
};
template <class T, class... Args>
auto BindOnce(void (T::*fn)(Args...), WeakPtr<T> target) {
  return [=](Args... args) { (target.get()->*fn)(args...); };
}
struct SingleThreadTaskRunner {
  static SingleThreadTaskRunner *GetCurrentDefault() {
    static SingleThreadTaskRunner runner;
    return &runner;
  }
  void PostTask(int, std::function<void()> fn) { posted = fn; }
  std::function<void()> posted;
};
struct DictValue { void Set(const char*, int) {} };
}  // namespace base

struct IOBuffer {
  Bytes b;
  int start = 0;
  explicit IOBuffer(int n = 0) : b(n) {}
  int offset() { return start; }
  void set_offset(int n) { start = n; }
  int capacity() { return int(b.size()); }
  int RemainingCapacity() { return capacity()-start; }
  uint8_t *data() { return b.data()+start; }
  void SetCapacity(int n) { b.resize(n); }
  base::span<uint8_t> everything() { return {b.data(),b.size()}; }
  base::span<uint8_t> span() { return everything().subspan(start); }
};
using IOBufferWithSize = IOBuffer;
using GrowableIOBuffer = IOBuffer;

// The driver controls socket readiness. Delayed writes retain the exact
// pointer that Chromium submits, so premature ring reuse changes the trace.
struct StreamSocket {
  Bytes incoming;
  bool eof = false;
  std::function<void(int)> read_ready;
  const uint8_t *pending = nullptr;
  int pending_len = 0;
  bool IsConnected() const { return !eof || !incoming.empty(); }
  bool IsConnectedAndIdle() const { return !eof && incoming.empty(); }
  int ReadIfReady(IOBuffer *buf, int len, std::function<void(int)> cb) {
    CHECK(!read_ready);
    if (incoming.empty()) {
      if (eof) return 0;
      read_ready = cb;
      return ERR_IO_PENDING;
    }
    int n = std::min(len,int(incoming.size()));
    std::memcpy(buf->data(),incoming.data(),n);
    incoming.erase(incoming.begin(),incoming.begin()+n);
    return n;
  }
  int Read(IOBuffer*,int,int) { CHECK(false); return 0; }
  int Write(IOBuffer *buf, int n, int, int) {
    CHECK(!pending);
    pending = buf->data();
    pending_len = n;
    return ERR_IO_PENDING;
  }
  void Deliver(Bytes bytes) {
    incoming.insert(incoming.end(),bytes.begin(),bytes.end());
    if (read_ready) {
      auto cb = std::move(read_ready);
      read_ready = {};
      cb(OK);
    }
  }
};

struct Delegate {
  virtual void OnReadReady() = 0;
  virtual void OnWriteReady() = 0;
};

struct SocketBIOAdapter {
  StreamSocket *socket_;
  Delegate *delegate_;
  base::Factory<SocketBIOAdapter> weak_factory_{this};
  int read_callback_ = 0, write_callback_ = 0;
  int read_buffer_capacity_ = kCapacity, write_buffer_capacity_ = kCapacity;
  std::shared_ptr<IOBuffer> read_buffer_, write_buffer_;
  size_t read_offset_ = 0, write_buffer_used_ = 0;
  int read_result_ = 0, write_error_ = OK;
  bssl::UniquePtr<BIO> bio_;
  BIO *bio() { return bio_.get(); }
  bool HasPendingReadData();
  int BIORead(base::span<uint8_t>);
  void HandleSocketReadResult(int);
  void OnSocketReadComplete(int);
  void OnSocketReadIfReadyComplete(int);
  int BIOWrite(base::span<const uint8_t>);
  void SocketWrite();
  void HandleSocketWriteResult(int);
  void OnSocketWriteComplete(int);
  void CallOnReadReady();

  SocketBIOAdapter(StreamSocket *socket, Delegate *delegate)
      : socket_(socket),delegate_(delegate) {
    static auto *method = []() {
      auto *m = BIO_meth_new(0,nullptr);
      CHECK(m);
      CHECK(BIO_meth_set_read(m, [](BIO *bio, char *p, int n) {
        BIO_clear_retry_flags(bio);
        auto *a = static_cast<SocketBIOAdapter*>(BIO_get_data(bio));
        return a->BIORead({reinterpret_cast<uint8_t*>(p),size_t(n)});
      }));
      CHECK(BIO_meth_set_write(m, [](BIO *bio, const char *p, int n) {
        BIO_clear_retry_flags(bio);
        auto *a = static_cast<SocketBIOAdapter*>(BIO_get_data(bio));
        return a->BIOWrite({reinterpret_cast<const uint8_t*>(p),size_t(n)});
      }));
      CHECK(BIO_meth_set_ctrl(m, [](BIO*,int cmd,long,void*) -> long {
        return cmd == BIO_CTRL_FLUSH;
      }));
      return m;
    }();
    bio_.reset(BIO_new(method));
    CHECK(bio_);
    BIO_set_data(bio(),this);
    BIO_set_init(bio(),1);
  }
};

namespace crypto { struct OpenSSLErrStackTracer { explicit OpenSSLErrStackTracer(int) {} }; }
struct OpenSSLErrorInfo {
  uint32_t error_code = 0;
  const char *file = nullptr;
  int line = 0;
};
enum class NetLogEventType {
  SSL_SOCKET_BYTES_RECEIVED, SSL_SOCKET_BYTES_SENT, SSL_HANDSHAKE_EARLY_DATA_REASON
};
struct NetLog {
  template<class... Args> void AddByteTransferEvent(Args...) {}
  template<class... Args> void AddEvent(Args...) {}
};
#define NetLogOpenSSLError(...)
#define IsGoogleHost(...) false
struct SSLClientSocketImpl : Delegate {
  base::Factory<SSLClientSocketImpl> weak_factory_{this};
  StreamSocket *stream_socket_ = nullptr;
  bool disconnected_ = false;
  SocketBIOAdapter *transport_adapter_ = nullptr;
  bssl::UniquePtr<SSL> ssl_;
  NetLog net_log_;
  struct { bool early_data_enabled = false, disable_post_handshake_peek_for_testing = false; } ssl_config_;
  bool handled_early_data_result_ = false, completed_connect_ = true, peek_complete_ = false;
  bool send_client_cert_ = false, client_private_key_ = false;
  bool client_cert_ = false, certificate_requested_ = false;
  int next_handshake_state_ = 0, signature_result_ = 0;
  int pending_read_error_ = kSSLClientSocketNoPendingResult;
  int pending_read_ssl_error_ = SSL_ERROR_NONE;
  OpenSSLErrorInfo pending_read_error_info_;
  std::shared_ptr<base::span<uint8_t>> user_read_buf_, user_write_buf_;
  size_t user_read_buf_len_ = 0, user_write_buf_len_ = 0;
  struct { bool is_null() const { return true; } } user_read_callback_;
  int read_result = ERR_IO_PENDING, write_result = ERR_IO_PENDING;
  bool IsConnected() const;
  bool IsConnectedAndIdle() const;
  void OnReadReady() override;
  void OnWriteReady() override;
  int DoPayloadRead(base::span<uint8_t>);
  int DoPayloadWrite();
  void DoPeek();
  void RetryAllOperations();

  void OnHandshakeIOComplete(int) { CHECK(false); }
  void DoReadCallback(int n) { read_result = n; user_read_buf_ = nullptr; }
  void DoWriteCallback(int n) { write_result = n; user_write_buf_ = nullptr; }
  void MaybeClearEarlyDataCache(int) {}
  int MapLastOpenSSLError(int, const crypto::OpenSSLErrStackTracer &, OpenSSLErrorInfo*);
};

#include "socket.inc"

static Bytes take_output(SSL *ssl) {
  BIO *bio = SSL_get_wbio(ssl);
  Bytes output(BIO_pending(bio));
  if (!output.empty()) {
    CHECK_EQ(BIO_read(bio,output.data(),output.size()),int(output.size()));
  }
  return output;
}

static void advance(SSL *from, SSL *to) {
  int rv = SSL_do_handshake(from);
  CHECK(rv == 1 || SSL_get_error(from,rv) == SSL_ERROR_WANT_READ);
  Bytes b = take_output(from);
  if (!b.empty()) {
    CHECK_EQ(BIO_write(SSL_get_rbio(to),b.data(),b.size()),int(b.size()));
  }
}

struct Connection {
  StreamSocket raw;
  SSLClientSocketImpl client;
  SocketBIOAdapter adapter{&raw,&client};
  bssl::UniquePtr<SSL> peer;
  Bytes delayed;
  Connection(SSL_CTX *client_ctx, SSL_CTX *server_ctx) {
    client.ssl_.reset(SSL_new(client_ctx));
    peer.reset(SSL_new(server_ctx));
    CHECK(client.ssl_ && peer);
    SSL *ssl = client.ssl_.get();
    SSL_set_connect_state(ssl);
    SSL_set_accept_state(peer.get());
    SSL_set_bio(ssl,BIO_new(BIO_s_mem()),BIO_new(BIO_s_mem()));
    SSL_set_bio(peer.get(),BIO_new(BIO_s_mem()),BIO_new(BIO_s_mem()));
    for (int i = 0; i < 4 && (!SSL_is_init_finished(ssl) || !SSL_is_init_finished(peer.get())); ++i) {
      advance(ssl,peer.get());
      advance(peer.get(),ssl);
      if (SSL_in_false_start(ssl) && SSL_is_init_finished(peer.get())) break;
    }
    CHECK(SSL_is_init_finished(ssl) || SSL_in_false_start(ssl));
    CHECK(SSL_is_init_finished(peer.get()));
    BIO *rbio = SSL_get_rbio(ssl);
    delayed.resize(BIO_pending(rbio));
    if (!delayed.empty()) {
      CHECK_EQ(BIO_read(rbio,delayed.data(),delayed.size()),int(delayed.size()));
    }
    client.stream_socket_ = &raw;
    client.transport_adapter_ = &adapter;
    BIO_up_ref(adapter.bio());
    SSL_set_bio(ssl,adapter.bio(),adapter.bio());
  }
  Bytes record(const char *p) {
    CHECK_EQ(SSL_write(peer.get(),p,std::strlen(p)),int(std::strlen(p)));
    return take_output(peer.get());
  }
  void complete_write(int n) {
    CHECK(raw.pending && n > 0 && n <= raw.pending_len);
    raw.pending = nullptr;
    raw.pending_len = 0;
    adapter.OnSocketWriteComplete(n);
  }
};

static int sessions;

static void send_byte(Connection &c) {
  uint8_t byte = 'q';
  base::span<uint8_t> in(&byte,1);
  auto &ssl = c.client;
  ssl.user_write_buf_ = std::make_shared<base::span<uint8_t>>(in);
  ssl.user_write_buf_len_ = 1;
  CHECK_EQ(ssl.DoPayloadWrite(),1);
  ssl.user_write_buf_ = nullptr;
  while (c.raw.pending) {
    int len = c.raw.pending_len;
    CHECK_EQ(BIO_write(SSL_get_rbio(c.peer.get()),c.raw.pending,len),len);
    c.complete_write(len);
  }
  CHECK_EQ(SSL_read(c.peer.get(),&byte,1),1);
  CHECK_EQ(byte,'q');
}

// Exercise SSL_peek through the final TLS 1.2 flight and TLS 1.3 tickets
// plus KeyUpdate. The first SSL_read may also be waiting for its buffer.
static void progress_case(Connection &c, int version, int pending) {
  auto &ssl = c.client;
  CHECK_EQ(SSL_in_false_start(ssl.ssl_.get()),version == 12);
  if (version == 12) {
    send_byte(c);  // Accepted before the server Finished is available.
  } else {
    CHECK(SSL_key_update(c.peer.get(),SSL_KEY_UPDATE_REQUESTED));
  }
  Bytes input = c.delayed, data = c.record("0123456789");
  input.insert(input.end(),data.begin(),data.end());
  uint8_t result[32] = {};
  base::span<uint8_t> out(result,sizeof(result));
  if (pending) {
    CHECK_EQ(ssl.DoPayloadRead(out),ERR_IO_PENDING);
    ssl.user_read_buf_ = std::make_shared<base::span<uint8_t>>(out);
    ssl.user_read_buf_len_ = out.size();
  } else {
    ssl.DoPeek();
  }
  int record = 0;
  while (!input.empty()) {
    CHECK_GE(input.size(),5u);
    int len = 5 + 256 * input[3] + input[4];
    CHECK_LE(size_t(len),input.size());
    int prev = 0;
    for (int end : {1,4,5,len-1,len}) {
      if (end <= prev) continue;
      CHECK(c.raw.read_ready);
      c.raw.Deliver(Bytes(input.begin()+prev,input.begin()+end));
      std::printf("P %d %d %d %d %d %d %d %d %d %d %d\n",version,pending,record,input[0],
                  end==len,SSL_is_init_finished(ssl.ssl_.get()),sessions,ssl.peek_complete_,
                  ssl.read_result,ssl.IsConnected(),ssl.IsConnectedAndIdle());
      prev = end;
    }
    input.erase(input.begin(),input.begin()+len);
    ++record;
  }
  if (!pending) ssl.read_result = ssl.DoPayloadRead(out);
  CHECK_EQ(ssl.read_result,10);
  CHECK(!std::memcmp(result,"0123456789",10));
  CHECK_EQ(sessions,version == 12 ? 1 : 2);
  if (version == 13) send_byte(c);  // Includes the KeyUpdate response.
}

// Feed the same two real records at every boundary of the second record.
// The first read either completes inline or is retried by OnReadReady.
static void read_case(Connection &c, int pending, int cut) {
  auto &ssl = c.client;
  auto first = c.record("0123456789"), second = c.record("next");
  CHECK_EQ(second.size(),26u);
  first.insert(first.end(),second.begin(),second.begin()+cut);
  uint8_t data[64] = {};
  base::span<uint8_t> out(data,sizeof(data));
  if (pending) {
    CHECK_EQ(ssl.DoPayloadRead(out),ERR_IO_PENDING);
    ssl.user_read_buf_ = std::make_shared<base::span<uint8_t>>(out);
    ssl.user_read_buf_len_ = out.size();
    c.raw.Deliver(first);
  } else {
    c.raw.Deliver(first);
    ssl.read_result = ssl.DoPayloadRead(out);
  }
  CHECK(ssl.read_result == 10 || ssl.read_result == 14);
  int after_first = ssl.peek_complete_;
  ssl.DoPeek();
  if (cut < 26) c.raw.Deliver(Bytes(second.begin()+cut,second.end()));
  int pending_read = c.adapter.HasPendingReadData() || !c.raw.incoming.empty();
  int peek_done = ssl.peek_complete_;
  int connected = ssl.IsConnected(), idle = ssl.IsConnectedAndIdle();
  int last = 0;
  if (ssl.read_result != 14) {
    last = ssl.DoPayloadRead(out.subspan(ssl.read_result));
    CHECK_EQ(last,4);
  }
  CHECK(!std::memcmp(data,"0123456789next",14));
  std::printf("%d %d %d %d %d %d %d %d %d\n",pending,cut,ssl.read_result,after_first,
              peek_done,pending_read,last,connected,idle);
}

// The client sees a short read, two coalesced records, and TCP EOF at
// every possible position in the peer's encrypted close_notify alert.
static void eof_case(Connection &c, int limit, int cut) {
  auto &ssl = c.client;
  Bytes input = c.record("0123456789"), next = c.record("next");
  CHECK_GE(SSL_shutdown(c.peer.get()),0);
  Bytes alert = take_output(c.peer.get());
  CHECK_EQ(alert.size(),24u);
  input.insert(input.end(),next.begin(),next.end());
  input.insert(input.end(),alert.begin(),alert.begin()+cut);
  c.raw.eof = true;
  c.raw.Deliver(input);
  uint8_t data[64] = {};
  base::span<uint8_t> out(data,sizeof(data));
  int total = 0, eof = 0;
  for (int i = 0; eof < 2; ++i) {
    CHECK_LT(i,5);
    int n = ssl.DoPayloadRead(i == 0 ? out.first(limit) : out.subspan(total));
    CHECK_GE(n,0);
    if (n == 0) ++eof;
    total += n;
    if (i == 0) ssl.DoPeek();
    std::printf("EOF %d %d %d %d %d %d %d %d %d\n",limit,cut,i,n,ssl.pending_read_error_,
                c.adapter.HasPendingReadData(),ssl.peek_complete_,ssl.IsConnected(),
                ssl.IsConnectedAndIdle());
  }
  CHECK_EQ(total,14);
  CHECK(!std::memcmp(data,"0123456789next",14));
}

// Defer a fatal error following a valid record. A peer alert and a local
// authentication failure have distinct Chromium error mappings.
static void alert_case(Connection &c, int alert) {
  auto &ssl = c.client;
  Bytes input = c.record("0123456789"), second;
  if (alert == 0) {
    second = c.record("next");
    second.back() ^= 1;
  } else {
    CHECK_EQ(SSL_send_fatal_alert(c.peer.get(),alert),1);
    second = take_output(c.peer.get());
  }
  input.insert(input.end(),second.begin(),second.end());
  c.raw.Deliver(input);
  uint8_t data[64] = {};
  base::span<uint8_t> out(data,sizeof(data));
  CHECK_EQ(ssl.DoPayloadRead(out),10);
  CHECK(!std::memcmp(data,"0123456789",10));
  int deferred = ssl.pending_read_error_;
  int next = ssl.DoPayloadRead(out);
  ssl.DoPeek();
  int repeated = ssl.DoPayloadRead(out);
  CHECK_LT(deferred,0);
  CHECK_EQ(deferred,next);
  std::printf("A %d %d %d %d\n",alert,deferred,next,repeated);
  if (alert == 0) {
    CHECK(c.raw.pending);
    int len = c.raw.pending_len;
    CHECK_EQ(BIO_write(SSL_get_rbio(c.peer.get()),c.raw.pending,len),len);
    c.complete_write(len);
    int n = SSL_read(c.peer.get(),data,sizeof(data));
    CHECK_LT(n,0);
    CHECK_EQ(SSL_get_error(c.peer.get(),n),SSL_ERROR_SSL);
    CHECK_EQ(ERR_GET_REASON(ERR_peek_error()),SSL_R_SSLV3_ALERT_BAD_RECORD_MAC);
    ERR_clear_error();
  } else {
    CHECK(!c.raw.pending);
  }
}

static void write_case(Connection &c, int n) {
  auto &ssl = c.client;
  Bytes data(n,0x33);
  base::span<uint8_t> in(data.data(),data.size());
  ssl.user_write_buf_ = std::make_shared<base::span<uint8_t>>(in);
  ssl.user_write_buf_len_ = in.size();
  ssl.write_result = ssl.DoPayloadWrite();
  if (ssl.write_result != ERR_IO_PENDING) ssl.user_write_buf_ = nullptr;
  int i = 0;
  do {
    std::printf("%d %d %d %zu %d %d %d\n",n,i,ssl.write_result,c.adapter.write_buffer_used_,
                c.raw.pending_len,ssl.IsConnected(),ssl.IsConnectedAndIdle());
    if (!c.raw.pending) break;
    int step = std::min(c.raw.pending_len,1 + (i*12757+8491)%kCapacity);
    CHECK_EQ(BIO_write(SSL_get_rbio(c.peer.get()),c.raw.pending,step),step);
    c.complete_write(step);
    ++i;
  } while (true);
  CHECK_EQ(ssl.write_result,n);
  Bytes got(n);
  for (int offset = 0; offset < n;) {
    int rv = SSL_read(c.peer.get(),got.data()+offset,n-offset);
    CHECK(rv>0);
    offset += rv;
  }
  CHECK(got == data);
}

int main(int argc,char **argv) {
  CHECK_EQ(argc,3);
  bssl::UniquePtr<SSL_CTX> client(SSL_CTX_new(TLS_method())), server(SSL_CTX_new(TLS_method()));
  CHECK(client && server);
  CHECK(SSL_CTX_set_min_proto_version(client.get(),TLS1_3_VERSION));
  CHECK(SSL_CTX_set_min_proto_version(server.get(),TLS1_3_VERSION));
  CHECK(SSL_CTX_set_num_tickets(server.get(),0));
  CHECK(SSL_CTX_use_certificate_chain_file(server.get(),argv[1]));
  CHECK(SSL_CTX_use_PrivateKey_file(server.get(),argv[2],SSL_FILETYPE_PEM));
  for (int pending : {0,1}) {
    for (int cut = 0; cut <= 26; ++cut) {
      Connection c(client.get(),server.get());
      read_case(c,pending,cut);
    }
  }
  for (int n : {1,16383,16384,16385,17363,17364,17365,32768,65535,131071}) {
    Connection c(client.get(),server.get());
    write_case(c,n);
  }
  for (int limit : {1,10,11,14,64}) {
    for (int cut = 0; cut <= 24; ++cut) {
      Connection c(client.get(),server.get());
      eof_case(c,limit,cut);
    }
  }
  for (int alert : {0,10,20,22,30,40,42,43,44,45,46,47,48,49,50,51,70,71,80,112,116,120}) {
    Connection c(client.get(),server.get());
    alert_case(c,alert);
  }
  SSL_CTX_set_session_cache_mode(client.get(),SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(client.get(),[](SSL*,SSL_SESSION*) { ++sessions; return 0; });
  SSL_CTX_set_mode(client.get(),SSL_MODE_ENABLE_FALSE_START);
  CHECK(SSL_CTX_set_num_tickets(server.get(),2));
  static const uint8_t alpn[] = {2,'h','2'};
  CHECK_EQ(SSL_CTX_set_alpn_protos(client.get(),alpn,sizeof(alpn)),0);
  SSL_CTX_set_alpn_select_cb(server.get(),[](SSL*,const uint8_t **out,uint8_t *len,
      const uint8_t*,unsigned,void*) -> int {
    *out = alpn+1;
    *len = 2;
    return SSL_TLSEXT_ERR_OK;
  },nullptr);
  for (int version : {13,12}) {
    if (version == 12) {
      CHECK(SSL_CTX_set_min_proto_version(client.get(),TLS1_2_VERSION));
      CHECK(SSL_CTX_set_min_proto_version(server.get(),TLS1_2_VERSION));
      CHECK(SSL_CTX_set_max_proto_version(server.get(),TLS1_2_VERSION));
      CHECK(SSL_CTX_set_strict_cipher_list(server.get(),"ECDHE-ECDSA-AES128-GCM-SHA256"));
    }
    for (int pending : {0,1}) {
      sessions = 0;
      Connection c(client.get(),server.get());
      progress_case(c,version,pending);
    }
  }
}
