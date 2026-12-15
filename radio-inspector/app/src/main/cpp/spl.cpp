#include <jni.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

static constexpr size_t NDM_V2_HEADER_SIZE = 74;
static constexpr size_t NDM_MAX_CHUNK_SIZE = 65536;
static constexpr size_t SHAKUNI_MAX_RAM_BYTES = 524288; // 512 KB ceiling

static uint32_t crc(const std::vector<uint8_t>& b) {
 uint32_t c=0xffffffffu;
 for(auto x:b){c^=x;for(int i=0;i<8;i++)c=(c>>1)^(0xedb88320u & (0u-(c&1u)));}
 return ~c;
}

static void write_u32_le(uint8_t* dst, uint32_t v) {
 dst[0] = static_cast<uint8_t>(v & 0xffu);
 dst[1] = static_cast<uint8_t>((v >> 8) & 0xffu);
 dst[2] = static_cast<uint8_t>((v >> 16) & 0xffu);
 dst[3] = static_cast<uint8_t>((v >> 24) & 0xffu);
}

static void write_u64_le(uint8_t* dst, uint64_t v) {
 for (int i = 0; i < 8; ++i) {
  dst[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xffu);
 }
}

static uint64_t read_u64_le(const uint8_t* src) {
 uint64_t v = 0;
 for (int i = 0; i < 8; ++i) {
  v |= (static_cast<uint64_t>(src[i]) << (8 * i));
 }
 return v;
}

static bool validateNdmPackingAndShakuni() {
 std::vector<uint8_t> frame(NDM_V2_HEADER_SIZE + 4, 0);
 frame[0] = 'M'; frame[1] = 'C'; frame[2] = 'N'; frame[3] = 'D';
 frame[4] = 2;
 frame[5] = 0x01;
 write_u64_le(frame.data() + 22, 128ULL);
 write_u64_le(frame.data() + 30, 4096ULL);
 write_u32_le(frame.data() + 38, 4u);
 if (frame.size() != 78 || read_u64_le(frame.data() + 22) != 128ULL || read_u64_le(frame.data() + 30) != 4096ULL) {
  return false;
 }
 if (SHAKUNI_MAX_RAM_BYTES != 524288u || (8u * NDM_MAX_CHUNK_SIZE) != SHAKUNI_MAX_RAM_BYTES) {
  return false;
 }
 return true;
}

static long currentProcessRssKb() {
 std::ifstream status("/proc/self/status");
 std::string line;
 while (std::getline(status, line)) {
  if (line.rfind("VmRSS:", 0) == 0) {
   long kb = 0;
   if (std::sscanf(line.c_str() + 6, "%ld", &kb) == 1) {
    return kb;
   }
  }
 }
 return -1;
}

extern "C" JNIEXPORT jboolean JNICALL Java_org_mycore_inspector_SignalCore_selfTest(JNIEnv*,jclass){
 const std::vector<uint8_t> known={'1','2','3','4','5','6','7','8','9'};
 bool crcOk = (crc(known) == 0xcbf43926u);
 bool ndmOk = validateNdmPackingAndShakuni();
 return (crcOk && ndmOk) ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jlong JNICALL Java_org_mycore_inspector_SignalCore_currentRssBytes(JNIEnv*, jclass) {
 long kb = currentProcessRssKb();
 return kb >= 0 ? static_cast<jlong>(kb) * 1024L : -1L;
}

extern "C" JNIEXPORT jbyteArray JNICALL Java_org_mycore_inspector_SignalCore_frame(JNIEnv* e,jclass,jbyteArray input){
 if(!input)return nullptr;
 auto n=e->GetArrayLength(input);
 if(n<0 || static_cast<size_t>(n)>NDM_MAX_CHUNK_SIZE)return nullptr;
 std::vector<uint8_t> b(8+n);
 b[0]='M';b[1]='C';b[2]=1;b[3]=0;
 for(int i=0;i<4;i++)b[4+i]=static_cast<uint8_t>(static_cast<uint32_t>(n)>>(24-8*i));
 e->GetByteArrayRegion(input,0,n,reinterpret_cast<jbyte*>(b.data()+8));
 if(e->ExceptionCheck())return nullptr;
 auto c=crc(b);for(int i=0;i<4;i++)b.push_back(static_cast<uint8_t>(c>>(24-8*i)));
 auto out=e->NewByteArray(static_cast<jsize>(b.size()));
 if(out)e->SetByteArrayRegion(out,0,static_cast<jsize>(b.size()),reinterpret_cast<const jbyte*>(b.data()));
 return out;
}

extern "C" JNIEXPORT jbyteArray JNICALL Java_org_mycore_inspector_SignalCore_packNdmV2(
 JNIEnv* e, jclass, jbyte flags, jbyteArray msgId, jlong offset, jlong totalSize, jbyteArray authTag, jbyteArray ciphertext) {
 if (!msgId || !authTag || !ciphertext) return nullptr;
 jsize idLen = e->GetArrayLength(msgId);
 jsize tagLen = e->GetArrayLength(authTag);
 jsize payLen = e->GetArrayLength(ciphertext);
 if (idLen < 16 || tagLen < 32 || payLen < 0 || static_cast<size_t>(payLen) > NDM_MAX_CHUNK_SIZE) {
  return nullptr;
 }
 std::vector<uint8_t> frame(NDM_V2_HEADER_SIZE + static_cast<size_t>(payLen), 0);
 frame[0] = 'M'; frame[1] = 'C'; frame[2] = 'N'; frame[3] = 'D';
 frame[4] = 2; // version 2
 frame[5] = static_cast<uint8_t>(flags);
 e->GetByteArrayRegion(msgId, 0, 16, reinterpret_cast<jbyte*>(frame.data() + 6));
 write_u64_le(frame.data() + 22, static_cast<uint64_t>(offset));
 write_u64_le(frame.data() + 30, static_cast<uint64_t>(totalSize));
 write_u32_le(frame.data() + 38, static_cast<uint32_t>(payLen));
 e->GetByteArrayRegion(authTag, 0, 32, reinterpret_cast<jbyte*>(frame.data() + 42));
 if (payLen > 0) {
  e->GetByteArrayRegion(ciphertext, 0, payLen, reinterpret_cast<jbyte*>(frame.data() + NDM_V2_HEADER_SIZE));
 }
 if (e->ExceptionCheck()) return nullptr;
 auto out = e->NewByteArray(static_cast<jsize>(frame.size()));
 if (out) {
  e->SetByteArrayRegion(out, 0, static_cast<jsize>(frame.size()), reinterpret_cast<const jbyte*>(frame.data()));
 }
 return out;
}

extern "C" JNIEXPORT jint JNICALL Java_org_mycore_inspector_SignalCore_shakuniMaxBufferBytes(JNIEnv*, jclass) {
 return static_cast<jint>(SHAKUNI_MAX_RAM_BYTES);
}

#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <string>
#include <poll.h>
#include <chrono>
#include <set>
#include <sstream>
#include <linux/qrtr.h>
#include <endian.h>
static std::string probeQrtr(){
 // Linux UAPI AF_QIPCRTR = 42. Read-only discovery and DMS revision query.
 int fd=socket(42,SOCK_DGRAM|SOCK_CLOEXEC,0);
 std::string result;
 if(fd<0){int err=errno;result="QRTR socket unavailable: errno "+std::to_string(err)+" ("+strerror(err)+")";}
 else {
 result="QRTR socket opened successfully.";
 sockaddr_qrtr local{}; socklen_t len=sizeof(local);
 if(getsockname(fd,reinterpret_cast<sockaddr*>(&local),&len)<0){
  result+=" Local address failed: "+std::to_string(errno);
 } else {
  sockaddr_qrtr dest{};dest.sq_family=42;dest.sq_node=local.sq_node;dest.sq_port=QRTR_PORT_CTRL;
  qrtr_ctrl_pkt req{};req.cmd=htole32(QRTR_TYPE_NEW_LOOKUP);
  if(sendto(fd,&req,sizeof(req),0,reinterpret_cast<sockaddr*>(&dest),sizeof(dest))<0){
   result+=" Lookup rejected: "+std::to_string(errno);
  } else {
   std::set<std::string> services;
   bool ended=false;
   sockaddr_qrtr dms{}; bool foundDms=false;
   auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
   while(std::chrono::steady_clock::now()<deadline && !ended){
    pollfd pfd{fd,POLLIN,0};
    if(poll(&pfd,1,100)<=0)continue;
    qrtr_ctrl_pkt reply{};sockaddr_qrtr src{};socklen_t sl=sizeof(src);
    auto n=recvfrom(fd,&reply,sizeof(reply),MSG_DONTWAIT,reinterpret_cast<sockaddr*>(&src),&sl);
    if(n!=sizeof(reply)||src.sq_port!=QRTR_PORT_CTRL||le32toh(reply.cmd)!=QRTR_TYPE_NEW_SERVER)continue;
    auto service=le32toh(reply.server.service),node=le32toh(reply.server.node),port=le32toh(reply.server.port);
    if(!service&&!node&&!port){ended=true;break;}
    if(service==2 && !foundDms){dms.sq_family=42;dms.sq_node=node;dms.sq_port=port;foundDms=true;}
    services.insert("service="+std::to_string(service)+" instance="+std::to_string(le32toh(reply.server.instance))+" node="+std::to_string(node)+" port="+std::to_string(port));
   }
   result+=" Lookup "+std::string(ended?"completed":"timed out")+"; advertised endpoints: "+std::to_string(services.size());
   for(const auto& entry:services)result+="\n"+entry;
   if(!foundDms)result+="\nQMI DMS endpoint not discovered.";
   else {
    // QMI DMS Get Revision (0x0023), empty request, transaction 1.
    const uint8_t request[]={0,1,0,0x23,0,0,0};
    if(sendto(fd,request,sizeof(request),MSG_DONTWAIT,reinterpret_cast<sockaddr*>(&dms),sizeof(dms))!=sizeof(request)){
     result+="\nQMI query rejected: "+std::to_string(errno);
    } else {
     bool matched=false;
     auto until=std::chrono::steady_clock::now()+std::chrono::seconds(2);
     while(std::chrono::steady_clock::now()<until){
      pollfd pfd{fd,POLLIN,0};if(poll(&pfd,1,100)<=0)continue;
      uint8_t b[4096];sockaddr_qrtr src{};socklen_t sl=sizeof(src);
      auto n=recvfrom(fd,b,sizeof(b),MSG_DONTWAIT,reinterpret_cast<sockaddr*>(&src),&sl);
      if(n<7||src.sq_node!=dms.sq_node||src.sq_port!=dms.sq_port||b[0]!=2||b[1]!=1||b[2]!=0||b[3]!=0x23||b[4]!=0)continue;
      size_t end=7u+b[5]+256u*b[6];if(end!=static_cast<size_t>(n))continue;
      for(size_t i=7;i+3<=end;){
       unsigned type=b[i];size_t count=b[i+1]+256u*b[i+2];i+=3;
       if(count>end-i)break;
       if(type==2&&count==4){
        unsigned status=b[i]+256u*b[i+1],error=b[i+2]+256u*b[i+3];
        result+="\nQMI DMS response received: result="+std::to_string(status)+" error="+std::to_string(error);
        matched=true;break;
       }
       i+=count;
      }
      if(matched)break;
     }
     if(!matched)result+="\nQMI query timed out without a validated response.";
    }
   }
  }
 }
 close(fd);
 result+="\nPhysical RF uplink and reception NOT verified.";
}
 return result;
}

extern "C" JNIEXPORT jstring JNICALL Java_org_mycore_inspector_SignalCore_probeQrtr(JNIEnv* env,jclass){
 return env->NewStringUTF(probeQrtr().c_str());
}

#ifdef MYCORE_SHELL_PROBE
int main(){
 std::printf("Execution UID: %u\n", static_cast<unsigned>(getuid()));
 std::puts(probeQrtr().c_str());
 return 0;
}
#endif
