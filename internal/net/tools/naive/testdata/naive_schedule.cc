// Test adapters for the marked methods from preamble_getter.cc and
// naive_proxy.cc. All network calls end at the callback boundary. URL
// parsing, link filtering, selection, rotation and idle checks are upstream.
#include <map>
#include <memory>
#include <vector>
#include "../../../base/testdata/gurl_adapter.h"
#include "../../../base/testdata/reference_io.h"

#define CHECK_LT(x,y) CHECK((x)<(y))
#define FROM_HERE 0
#define LOG(...) DCHECK(0)
#define BindOnce(...) NoCallback()

namespace net {
std::vector<std::string_view> ExtractLinkAndScriptURLs(std::string_view);
}
namespace base {
extern uint64_t next_random;
int RandIntInclusive(int,int);
using TimeDelta=int64_t;
TimeDelta instant;
struct TimeTicks {
 TimeDelta v=0;
 bool is_null() const {return !v;}
 static TimeTicks Now() {return {instant};}
 TimeTicks operator+(TimeDelta d)const{return {v+d};}
 TimeDelta operator-(TimeTicks t)const{return v-t.v;}
 bool operator>(TimeTicks t)const{return v>t.v;}
};
int NoCallback() {return 0;}
TimeDelta Seconds(int n){return n;}
struct SingleThreadTaskRunner {
 static SingleThreadTaskRunner* GetCurrentDefault(){return nullptr;}
 void PostDelayedTask(int,int,TimeDelta){std::abort();}
};
}

namespace schedule {
using net::ExtractLinkAndScriptURLs;
constexpr int OK=0, ERR_IO_PENDING=-1, ERR_INSUFFICIENT_RESOURCES=-12, ERR_TIMED_OUT=-7;
int ErrorToShortString(int n){return n;}

constexpr std::string_view origin="https://proxy.test:8443/";
struct ProxyServer{
 std::string_view GetHost()const{return "proxy.test";}
 int GetPort()const{return 8443;}
};
const ProxyServer server;
struct PreambleGetter {
 enum State{STATE_NONE,STATE_READ};
 struct Request {
  std::string path,ext,last_content;
  std::unique_ptr<std::string> read_buffer;
  State next_state=STATE_NONE;
 };
 std::vector<std::unique_ptr<Request>> requests_;
 GURL root_{origin,url::ParseStandardUrl(origin),true};
 const ProxyServer* proxy_server_=&server;
 std::string sent;
 PreambleGetter(){
  requests_.push_back(std::make_unique<Request>());
  requests_[0]->path="/";
 }
 int Start(int,size_t index=0,bool log=true){
  auto& req=*requests_[index];
  sent+=(log?"+":"*")+std::to_string(req.path.size())+":"+req.path+","+req.ext;
  return ERR_IO_PENDING;
 }
 int DoReadComplete(size_t preamble_index,int result);
 void StartOne();
};
struct NetworkAnonymizationKey {
 int n;
 static NetworkAnonymizationKey CreateTransient(){static int id=0;return {++id};}
 bool operator!=(NetworkAnonymizationKey o)const{return n!=o.n;}
};
struct NaiveConnection {
 unsigned key;
 NetworkAnonymizationKey nak;
 base::TimeTicks last;
 unsigned id()const{return key;}
 base::TimeTicks GetLastWriteTime()const{return last;}
 NetworkAnonymizationKey network_anonymization_key()const{return nak;}
 void Disconnect(){}
};
struct Session { void CloseIdleConnections(const char*){} };
struct NaiveProxy {
 struct Tunnel {
  NetworkAnonymizationKey nak=NetworkAnonymizationKey::CreateTransient();
  base::TimeTicks deadline;
  std::unique_ptr<PreambleGetter> url_getter;
 };
 enum class State{kAccept,kPreamble,kConnect};
 unsigned next_id_=0;
 unsigned concurrency_;
 bool secure;
 base::TimeDelta tunnel_timeout_,idle_timeout_;
 State next_state_=State::kAccept;
 std::vector<Tunnel> tunnels_;
 std::map<unsigned,std::unique_ptr<NaiveConnection>> connection_by_id_;
 Session session;
 Session* session_=&session;
 NaiveProxy(unsigned n,bool capable):concurrency_(n),secure(capable),tunnels_(n){}
 bool IsSessionCapable()const{return secure;}
 void Close(unsigned id,int){connection_by_id_.erase(id);}
 int DoAcceptComplete(int result);
 int DoPreambleComplete(int result);
 void CleanUpIdleConnections();
};

#include "methods_schedule.h"

void resourceTrace(std::string_view input){
 PreambleGetter g;
 memcpy(&base::next_random,input.data(),8);
 auto stride=static_cast<unsigned char>(input[8])+1;
 input.remove_prefix(9);
 auto& root=*g.requests_[0];
 for(size_t pos=0;pos<input.size();pos+=stride){
  root.read_buffer=std::make_unique<std::string>(input.substr(pos,stride));
  root.next_state=PreambleGetter::STATE_NONE;
  CHECK(g.DoReadComplete(0,root.read_buffer->size())==OK);
  CHECK(root.next_state==PreambleGetter::STATE_READ);
 }
 for(int i=0;i<5;i++)g.StartOne();
 put_string(g.sent);
}
void rotationTrace(std::string_view input){
 NaiveProxy p(input[0],(input[1]&0x7f)!=0);
 std::string result;
 // TimeTicks in milliseconds so idle_timeout_ / 10 keeps fractions.
 auto u16=[&](size_t i){return uint8_t(input[i])*256+uint8_t(input[i+1]);};
 p.idle_timeout_=1000LL*u16(2);
 p.tunnel_timeout_=1000LL*u16(4);
 // The high bit asks for the same trace shortly after the clock origin.
 base::instant=(input[1]&0x80)?1000:1000000000;
 for(size_t pos=6;pos<input.size();pos+=4){
  int dt=u16(pos);
  base::instant+=(dt&0x8000)?(dt&0x7fff):1000*dt;
  int flags=input[pos+2];
  if(flags&1){
   CHECK(p.DoAcceptComplete(OK)==OK);
   auto& t=p.tunnels_[p.next_id_%p.concurrency_];
   if(p.next_state_==NaiveProxy::State::kPreamble){
    result+="P";
    t.url_getter=std::make_unique<PreambleGetter>();
    CHECK(p.DoPreambleComplete((flags&2)?-2:OK)==OK);
   }else if(t.url_getter){
    CHECK(!t.url_getter->sent.empty());
    t.url_getter->sent.clear();
    result+="S";
   }else{
    result+="C";
   }
   CHECK(p.next_state_==NaiveProxy::State::kConnect);
   unsigned id=p.next_id_++;
   auto conn=std::make_unique<NaiveConnection>();
   conn->key=id;
   conn->nak=t.nak;
   if(flags&4)conn->last=base::TimeTicks::Now();
   p.connection_by_id_[id]=std::move(conn);
  }
  if((flags&8)&&p.next_id_){
   unsigned target=(uint8_t)input[pos+3]%p.next_id_;
   auto it=p.connection_by_id_.find(target);
   if(it!=p.connection_by_id_.end())it->second->last=base::TimeTicks::Now();
  }
  if(flags&16)p.CleanUpIdleConnections();
  result+="[";
  for(const auto& [id,c]:p.connection_by_id_)result+=std::to_string(id)+",";
  result+="]";
 }
 put_string(result);
}
}

void traceNaive(char op,std::string_view input){
 static bool initialized=false;
 if(!initialized){
  initialized=true;
  url::AddStandardScheme("quic",url::SCHEME_WITH_HOST_PORT_AND_USER_INFORMATION);
  url::AddStandardScheme("socks",url::SCHEME_WITH_HOST_PORT_AND_USER_INFORMATION);
  url::AddStandardScheme("redir",url::SCHEME_WITH_HOST_AND_PORT);
 }
 if(op=='X')schedule::resourceTrace(input);
 if(op=='A')schedule::rotationTrace(input);
}
