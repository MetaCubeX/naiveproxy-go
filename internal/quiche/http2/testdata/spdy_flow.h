// Test adapter for net/spdy/{spdy_buffer,spdy_read_queue,spdy_write_queue,
// spdy_session,spdy_stream}.cc. The build script extracts the original
// methods. This file provides the IOBuffer, callbacks and a manual task
// runner whose only pending work is pumping DATA frames.
#pragma once
#include <cstring>
#include <deque>
#include <functional>

#define CHECK_EQ(a,b) CHECK((a)==(b))
#define CHECK_NE(a,b) CHECK((a)!=(b))
#define CHECK_GE(a,b) CHECK((a)>=(b))
#define CHECK_LE(a,b) CHECK((a)<=(b))
#define CHECK_GT(a,b) CHECK((a)>(b))
#define DCHECK_NE(a,b) QUICHE_DCHECK_NE(a,b)
#define DCHECK_GE(a,b) QUICHE_DCHECK_GE(a,b)
#define DCHECK_GT(a,b) QUICHE_DCHECK_GT(a,b)
#define DCHECK_LE(a,b) QUICHE_DCHECK_LE(a,b)
#define DCHECK_LT(a,b) QUICHE_DCHECK_LT(a,b)
#define DCHECK_IS_ON() 0
#define NOTREACHED() CHECK(false)
#define UNSAFE_BUFFERS(expr) expr
#define UMA_HISTOGRAM_ENUMERATION(...)
#define AddEvent(...) Ignore()
#define AddEventWithIntParams(...) Ignore()
#define RecordProtocolErrorHistogram(...)
#define DoDrainSession(...) std::abort()

template <typename T> using scoped_refptr = std::shared_ptr<T>;

namespace base {
template <typename T> using circular_deque = std::deque<T>;
template <typename T> struct WeakPtr {
  T* p = nullptr;
  T* get() const { return p; }
  T* operator->() const { return p; }
  explicit operator bool() const { return p != nullptr; }
  WeakPtr GetWeakPtr() const { return *this; }
};
template <typename T> struct RefCountedData {
  T data;
  RefCountedData() = default;
  explicit RefCountedData(T value) : data(std::move(value)) {}
};
template <typename T, typename... Args>
auto MakeRefCounted(Args&&... args) {
  return std::make_shared<T>(std::forward<Args>(args)...);
}
template <typename F> struct RepeatingCallback : std::function<F> {
  using std::function<F>::function;
  template <typename... Args> void Run(Args... args) const { (*this)(args...); }
};
template <typename M, typename T> auto BindRepeating(M method, WeakPtr<T> self, size_t n) {
  return [=](size_t m, auto source) { (self.p->*method)(n, m, source); };
}
template <typename T> struct FlowSpan : std::span<T> {
  using std::span<T>::span;
  FlowSpan(std::span<T> s) : std::span<T>(s) {}
  FlowSpan take_first(size_t n) {
    auto part = this->first(n);
    *this = this->subspan(n);
    return part;
  }
  void copy_from(std::span<const uint8_t> data) {
    CHECK_EQ(this->size(), data.size());
    std::memcpy(this->data(), data.data(), data.size());
  }
};
std::span<const uint8_t> as_byte_span(std::string_view s) {
  return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}
std::string StringPrintf(const char*, ...) { return {}; }
}  // namespace base

namespace net {
template <typename T> struct LibcppVector : std::vector<T> {
  ~LibcppVector() { while (!this->empty()) this->pop_back(); }
};
using NetworkTrafficAnnotationTag = int;
using MutableNetworkTrafficAnnotationTag = int;
using RequestPriority = int;
constexpr int MINIMUM_PRIORITY = 0, MAXIMUM_PRIORITY = 5, NUM_PRIORITIES = 6;
}  // namespace net

#include "net_spdy_queue.h"

namespace net {
constexpr int OK = 0, ERR_IO_PENDING = -1, ERR_HTTP2_FLOW_CONTROL_ERROR = -361;
constexpr int kMaxSpdyFrameChunkSize = (16 * 1024) - 9;
enum SpdySendStatus : int { MORE_DATA_TO_SEND, NO_MORE_DATA_TO_SEND };
struct FlowLog { void Ignore() const {} };
class IOBuffer {
 public:
  std::string bytes;
  size_t offset = 0;
  const char* data() const { return bytes.data() + offset; }
};
struct DrainableIOBuffer : IOBuffer {
  DrainableIOBuffer(IOBuffer* data, int length) { bytes.assign(data->data(), length); }
  void DidConsume(size_t n) { offset += n; CHECK_LE(offset, bytes.size()); }
  int BytesRemaining() const { return bytes.size() - offset; }
};
struct FlowDelegate {
  bool CanGreaseFrameType() const { return false; }
  void OnHeadersSent() {}
  void OnDataSent() {}
};

struct SpdySession {
  using ActiveStreamMap = std::map<spdy::SpdyStreamId, SpdyStream*>;
  ActiveStreamMap active_streams_;
  std::vector<SpdyStream*> created_streams_;
  std::array<base::circular_deque<spdy::SpdyStreamId>,NUM_PRIORITIES> stream_send_unstall_queue_;
  base::WeakPtr<SpdySession> weak_factory_{this};
  FlowLog net_log_;
  const FlowLog& net_log() const { return net_log_; }
  const std::unique_ptr<BufferedSpdyFramer> buffered_spdy_framer_ =
      std::make_unique<BufferedSpdyFramer>(1<<18, NetLogWithSource{});
  enum { STATE_AVAILABLE, STATE_DRAINING } availability_state_ = STATE_AVAILABLE;
  int session_send_window_size_ = 0;
  SpdyWriteQueue write_queue_;
  bool IsSendStalled() const { return session_send_window_size_ == 0; }
  bool GreasedFramesEnabled() const { return false; }
  void EnqueueGreasedFrame(base::WeakPtr<SpdyStream>) { std::abort(); }
  void MaybeSendPrefacePing() {} // no passage of idle time in this driver
  void MaybePostWriteLoop() {} // driven explicitly by D commands
  void CloseActiveStream(uint32_t, int) { std::abort(); }
  void ResetStream(uint32_t, int, const std::string&) { std::abort(); }
  std::unique_ptr<SpdyBuffer> CreateDataBuffer(spdy::SpdyStreamId, IOBuffer*, int,
                                                spdy::SpdyDataFlags, int*, bool*);
  void EnqueueStreamWrite(const base::WeakPtr<SpdyStream>&, spdy::SpdyFrameType,
                          std::unique_ptr<SpdyBufferProducer>);
  void EnqueueWrite(RequestPriority, spdy::SpdyFrameType, std::unique_ptr<SpdyBufferProducer>,
                    const base::WeakPtr<SpdyStream>&, const NetworkTrafficAnnotationTag&);
  void OnWriteBufferConsumed(size_t, size_t, SpdyBuffer::ConsumeSource);
  void IncreaseSendWindowSize(int);
  void DecreaseSendWindowSize(int32_t);
  void UpdateStreamsSendWindowSize(int32_t);
  void QueueSendStalledStream(const SpdyStream&);
  void ResumeSendStalledStreams();
  spdy::SpdyStreamId PopStreamToPossiblyResume();
};

class SpdyStream {
 public:
  enum ShouldRequeueStream { Requeue, DoNotRequeue };
  enum { STATE_IDLE, STATE_OPEN, STATE_HALF_CLOSED_LOCAL, STATE_HALF_CLOSED_REMOTE,
         STATE_CLOSED } io_state_ = STATE_OPEN;
  SpdySession* session_;
  spdy::SpdyStreamId stream_id_;
  RequestPriority priority_;
  bool send_stalled_by_flow_control_ = false;
  bool write_handler_guard_ = false;
  int32_t send_window_size_;
  scoped_refptr<DrainableIOBuffer> pending_send_data_;
  SpdySendStatus pending_send_status_ = MORE_DATA_TO_SEND;
  FlowLog net_log_;
  FlowDelegate sink;
  FlowDelegate* delegate_ = &sink;
  base::WeakPtr<SpdyStream> GetWeakPtr() { return {this}; }
  NetworkTrafficAnnotationTag traffic_annotation() const { return 0; }
  spdy::SpdyStreamId stream_id() const { return stream_id_; }
  RequestPriority priority() const { return priority_; }
  int32_t send_window_size() const { return send_window_size_; }
  void set_send_stalled_by_flow_control(bool v) { send_stalled_by_flow_control_ = v; }
  bool AdjustSendWindowSize(int32_t);
  void IncreaseSendWindowSize(int32_t);
  void DecreaseSendWindowSize(int32_t);
  void OnWriteBufferConsumed(size_t, size_t, SpdyBuffer::ConsumeSource);
  ShouldRequeueStream PossiblyResumeIfSendStalled();
  bool IsClosed() const;
  bool IsLocallyClosed() const;
  void SendData(IOBuffer*, int, SpdySendStatus);
  void QueueNextDataFrame();
  void OnFrameWriteComplete(spdy::SpdyFrameType, size_t);
  int OnHeadersSent();
  int OnDataSent(size_t);
};
}  // namespace net
#include "net_spdy_flow.h"

namespace {
void readQueue() {
  net::SpdyReadQueue q;
  for (auto n = get<uint32_t>(); n != 0; --n) {
    std::string data;
    switch (get<uint8_t>()) {
      case 'E': {
        data = getString();
        auto b = std::make_unique<net::SpdyBuffer>(base::as_byte_span(data));
        b->AddConsumeCallback([](size_t size, auto) { put<uint32_t>(size); });
        q.Enqueue(std::move(b));
        data.clear();
        break;
      }
      case 'D': {
        data.resize(get<uint32_t>());
        data.resize(q.Dequeue({reinterpret_cast<uint8_t*>(data.data()), data.size()}));
        break;
      }
      case 'C': q.Clear(); break;
      default: std::abort();
    }
    put<uint32_t>(0);
    putString(data);
    put<uint32_t>(q.GetTotalSize());
    put<uint8_t>(q.IsEmpty());
  }
  CHECK(q.IsEmpty());
}

void writeOne(net::SpdySession& s) {
  spdy::SpdyFrameType type;
  std::unique_ptr<net::SpdyBufferProducer> producer;
  base::WeakPtr<net::SpdyStream> st;
  int tag;
  if (!s.write_queue_.Dequeue(&type, &producer, &st, &tag)) {
    putString({});
    return;
  }
  auto b = producer->ProduceBuffer();
  auto data = b->GetRemaining();
  putString({reinterpret_cast<const char*>(data.data()), data.size()});
  b->Consume(data.size());
  st->OnFrameWriteComplete(type, data.size());
}

void flow() {
  std::vector<net::SpdyStream> streams(get<uint8_t>());
  net::SpdySession s;
  s.session_send_window_size_ = get<int32_t>();
  int initial = get<int32_t>();
  uint32_t id = 1;
  for (auto& st : streams) {
    st.stream_id_ = id;
    st.priority_ = get<uint8_t>();
    st.send_window_size_ = initial;
    st.session_ = &s;
    s.active_streams_[id] = &st;
    id += 2;
  }
  for (auto n = get<uint32_t>(); n != 0; --n) {
    auto op = get<uint8_t>();
    auto id = get<uint8_t>();
    switch (op) {
      case 'D': writeOne(s); break;
      case 'W': {
        auto fin = get<uint8_t>();
        net::IOBuffer b;
        b.bytes = getString();
        s.active_streams_.at(id)->SendData(&b, b.bytes.size(),
            fin ? net::NO_MORE_DATA_TO_SEND : net::MORE_DATA_TO_SEND);
        break;
      }
      case 'I': {
        auto delta = get<int32_t>();
        if (id == 0) s.IncreaseSendWindowSize(delta);
        else s.active_streams_.at(id)->IncreaseSendWindowSize(delta);
        break;
      }
      case 'S': {
        int setting = get<int32_t>();
        s.UpdateStreamsSendWindowSize(setting-initial);
        initial = setting;
        break;
      }
      case 'C': {
        auto* st = s.active_streams_.at(id);
        s.active_streams_.erase(id);
        s.write_queue_.RemovePendingWritesForStream(st);
        break;
      }
      default: std::abort();
    }
    put<int32_t>(s.session_send_window_size_);
    for (const auto& kv : s.active_streams_) {
      const auto& st = *kv.second;
      put<int32_t>(st.send_window_size_);
      put<uint8_t>(st.send_stalled_by_flow_control_);
      put<uint8_t>(st.IsLocallyClosed());
      put<int32_t>(st.pending_send_data_ ? st.pending_send_data_->BytesRemaining() : -1);
    }
    for (const auto& q : s.stream_send_unstall_queue_) {
      put<uint32_t>(q.size());
      for (auto id : q) put<uint8_t>(id);
    }
  }
  CHECK(s.write_queue_.IsEmpty());
}
}  // namespace
