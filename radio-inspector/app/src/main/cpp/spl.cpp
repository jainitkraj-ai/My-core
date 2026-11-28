#include <jni.h>
#include <cstdint>
#include <vector>
static uint32_t crc(const std::vector<uint8_t>& b) {
 uint32_t c=0xffffffffu;
 for(auto x:b){c^=x;for(int i=0;i<8;i++)c=(c>>1)^(0xedb88320u & (0u-(c&1u)));}
 return ~c;
}
extern "C" JNIEXPORT jboolean JNICALL Java_org_mycore_inspector_SignalCore_selfTest(JNIEnv*,jclass){
 const std::vector<uint8_t> known={'1','2','3','4','5','6','7','8','9'};
 return crc(known)==0xcbf43926u ? JNI_TRUE : JNI_FALSE;
}
extern "C" JNIEXPORT jbyteArray JNICALL Java_org_mycore_inspector_SignalCore_frame(JNIEnv* e,jclass,jbyteArray input){
 if(!input)return nullptr;
 auto n=e->GetArrayLength(input);
 if(n>65536)return nullptr;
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

#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <string>
extern "C" JNIEXPORT jstring JNICALL Java_org_mycore_inspector_SignalCore_probeQrtr(JNIEnv* env,jclass){
 // Linux UAPI AF_QIPCRTR = 42. No modem commands or RF transmission.
 int fd=socket(42,SOCK_DGRAM|SOCK_CLOEXEC,0);
 std::string result;
 if(fd<0){int err=errno;result="QRTR socket unavailable: errno "+std::to_string(err)+" ("+strerror(err)+")";}
 else {close(fd);result="QRTR socket opened successfully. Modem service access and uplink remain unverified.";}
 return env->NewStringUTF(result.c_str());
}
