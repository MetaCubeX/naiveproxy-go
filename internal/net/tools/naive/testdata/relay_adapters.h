// Synchronous driver for the pinned Push / OnPushComplete functions.
// Leave the next Pull to the input trace. PostTask records a yield.
#define FROM_HERE 0
namespace base {
using ::base::MakeRefCounted;
using ::base::NullCallback;
inline int Milliseconds(int n){return n;}
struct SingleThreadTaskRunner {
 bool posted=false;
 static SingleThreadTaskRunner* GetCurrentDefault(){
  static SingleThreadTaskRunner runner;
  return &runner;
 }
 void PostTask(int,int){posted=true;}
};
}

struct Endpoint {
 NaivePaddingSocket socket;
 int pushes=0;
 int Write(DrainableIOBuffer* buf,int n,int cb,int tag){
  ++pushes;
  // IOBuffer in this fixture is a string. Mimic DrainableIOBuffer::data().
  auto data=buf->buf->substr(buf->pos,n);
  return socket.Write(&data,n,cb,tag);
 }
};

struct NaiveConnection {
 std::shared_ptr<IOBuffer> read_buffers_[kNumDirections];
 std::shared_ptr<DrainableIOBuffer> write_buffers_[kNumDirections];
 int now=0,traffic_annotation_=0;
 int time_func_(){return now;}
 int last_write_time_[kNumDirections]={};
 int yield_after_time_[kNumDirections]={kYieldAfterDurationMilliseconds,0};
 int bytes_passed_without_yielding_[kNumDirections]={};
 bool write_pending_[kNumDirections]={};
 Endpoint endpoint;
 Endpoint* sockets_[kNumDirections]={nullptr,&endpoint};
 void Push(Direction,Direction,int);
 void OnPushComplete(Direction,Direction,int);
 void OnPushError(Direction,Direction,int err){if(err)std::abort();}
 void Pull(Direction,Direction){}
};
