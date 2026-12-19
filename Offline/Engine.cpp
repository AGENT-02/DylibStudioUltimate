#include "API.h"
#include <array>
#include <cmath>
#include <sstream>
#include <stdexcept>
#include <cstring>
#include <iomanip>

struct Reader {
    const uint8_t *p;
    size_t n;
    void check(uint64_t pos,uint64_t len) const {
        if(pos>n || len>n-pos) throw std::runtime_error("Out of range");
    }
    uint32_t u(size_t pos) const {
        check(pos,4);
        uint32_t v;
        memcpy(&v,p+pos,4);
        return v;
    }
    uint64_t wide(size_t pos) const {return u(pos)|(uint64_t(u(pos+4))<<32);}
    std::string name(size_t pos,size_t count) const {
        check(pos,count);
        std::string s;
        for(size_t i=0;i<count && p[pos+i];++i){
            auto c=p[pos+i];
            s+=c>=32 && c<=126 ? char(c) : '?';
        }
        return s;
    }
    void code(std::ostream& out,size_t pos,size_t len,uint64_t addr,int& budget){
        check(pos,len);
        for(size_t i=0;i+4<=len && budget>0;i+=4,--budget){
            uint32_t w=u(pos+i);
            auto pc=addr+i;
            out<<std::hex<<pc<<"  "<<std::setw(8)<<std::setfill('0')<<w<<"  ";
            if(w==0xd65f03c0) out<<"ret";
            else if(w==0xd65f0fff) out<<"retab";
            else if(w==0xd503233f) out<<"paciasp";
            else if(w==0xd503201f) out<<"nop";
            else if((w&0x7c000000)==0x14000000){
                int64_t delta=w&0x3ffffff;
                if(delta>=0x2000000) delta-=0x4000000;
                out<<(w>>31?"bl ":"b ")<<"0x"<<pc+4*delta;
            }else if((w&0x7f800000)==0x11000000 && (w&31)!=31 && ((w>>5)&31)!=31){
                auto r=w>>31?"x":"w";
                auto imm=((w>>10)&4095)<<((w>>22&1)*12);
                out<<std::dec<<"add "<<r<<(w&31)<<", "<<r<<((w>>5)&31)<<", #"<<imm
                   <<"   // "<<r<<(w&31)<<" = "<<r<<((w>>5)&31)<<" + "<<imm;
            }else out<<"unresolved";
            out<<"\n";
        }
    }
    void thin(std::ostringstream& out,int& budget){
        check(0,32);
        if(u(0)!=0xfeedfacf) {out<<"Unsupported slice\n";return;}
        bool arm=u(4)==0x100000c;
        out<<"Mach-O 64  "<<(arm?((u(8)&255)==2?"arm64e":"arm64"):"other CPU")
           <<"  type "<<std::dec<<u(12)<<"  commands "<<u(16)<<"\n";
        check(32,u(20));
        size_t pos=32,end=32ull+u(20);
        if(u(16)>65536) throw std::runtime_error("Command limit");
        for(uint32_t i=0;i<u(16);i++){
            if(end-pos<8) throw std::runtime_error("Short command");
            auto cmd=u(pos),len=u(pos+4);
            if(len<8 || len%8 || len>end-pos) throw std::runtime_error("Invalid command length");
            out<<std::hex<<"LC 0x"<<cmd<<" ";
            if(cmd==0x19){
                if(len<72 || u(pos+64)>(len-72)/80) throw std::runtime_error("Invalid segment");
                check(wide(pos+40),wide(pos+48));
                out<<name(pos+8,16)<<" vm 0x"<<wide(pos+24)<<" file 0x"<<wide(pos+40);
                for(unsigned j=0;j<u(pos+64);++j){
                    auto s=pos+72+j*80;
                    auto sec=name(s,16);
                    auto addr=wide(s+32),size=wide(s+40);
                    auto off=u(s+48);
                    out<<"\n  "<<sec<<" 0x"<<addr<<" @0x"<<off<<" size 0x"<<size;
                    auto kind=u(s+64)&255;
                    if(kind!=1 && kind!=12 && kind!=18) check(off,size);
                    if(arm && sec=="__text" && kind==0){
                        out<<"\n";
                        code(out,off,size,addr,budget);
                    }
                    if(out.tellp()>500000) throw std::runtime_error("Report limit");
                }
            }else if(cmd==12 || cmd==13 || cmd==0x80000018 || cmd==0x8000001f){
                if(len<24 || u(pos+8)>=len) throw std::runtime_error("Invalid dependency");
                out<<name(pos+u(pos+8),std::min(512u,len-u(pos+8)));
            }else if(cmd==2){
                if(len<24) throw std::runtime_error("Short symtab");
                auto base=u(pos+8),count=u(pos+12),str=u(pos+16),sz=u(pos+20);
                check(base,16ull*count);check(str,sz);
                out<<std::dec<<count<<" symbols";
                for(size_t j=0;j<count && j<256;j++){
                    auto idx=u(base+16*j);
                    if(idx>=sz) throw std::runtime_error("Invalid symbol");
                    out<<"\n  "<<std::hex<<wide(base+16*j+8)<<" "<<name(size_t(str)+idx,std::min(256u,sz-idx));
                }
            }else if(cmd==29 || cmd==0x80000034 || cmd==0x80000033 || cmd==38){
                if(len<16) throw std::runtime_error("Short linkedit");
                check(u(pos+8),u(pos+12));
                out<<(cmd==29?"signature":cmd==38?"function starts":cmd==0x80000034?"chained fixups":"exports")
                   <<" @0x"<<u(pos+8)<<" size 0x"<<u(pos+12);
            }
            out<<"\n";
            if(out.tellp()>500000) throw std::runtime_error("Report limit");
            pos+=len;
        }
        if(pos!=end) throw std::runtime_error("Command count mismatch");
    }
};
const char *inspectBytes(const uint8_t *p,size_t n){
    static thread_local std::string result;
    Reader r{p,n};
    std::ostringstream out;
    int budget=2048;
    try{
        std::array<size_t,256> counts{};
        for(size_t i=0;i<n;i++) counts[p[i]]++;
        double h=0;
        for(auto count:counts) if(count){double f=double(count)/n;h-=f*log2(f);}
        out<<"Entropy "<<h<<" bits/byte\n";
        if(n>=4 && r.u(0)==0xbebafeca){
            auto be=[&](size_t i){return __builtin_bswap32(r.u(i));};
            if(!be(4)||be(4)>32) throw std::runtime_error("FAT slice count");
            r.check(8,20*be(4));
            for(unsigned i=0;i<be(4);i++){
                auto off=be(16+20*i),len=be(20+20*i);
                r.check(off,len);
                out<<"Slice @0x"<<std::hex<<off<<"\n";
                Reader{p+off,len}.thin(out,budget);
            }
        }else if(n>=4 && r.u(0)==0xfeedfacf) r.thin(out,budget);
        else out<<"Data • no supported Mach-O header\n";
        if(!budget) out<<"Instruction preview limit reached\n";
    }catch(const std::exception& e){out<<"Stopped: "<<e.what()<<"\n";}
    result=out.str();
    return result.c_str();
}

#include <zlib.h>
int unpackEntry(const uint8_t *src,unsigned n,uint8_t *dst,unsigned size,unsigned method,unsigned crc){
    if(!size || size>64*1024*1024 || !n) return 0;
    if(method==0){
        if(n!=size) return 0;
        memcpy(dst,src,size);
    }else if(method==8){
        z_stream stream{};
        stream.next_in=const_cast<Bytef*>(src);
        stream.avail_in=n;
        stream.next_out=dst;
        stream.avail_out=size;
        if(inflateInit2(&stream,-MAX_WBITS)!=Z_OK) return 0;
        int status=inflate(&stream,Z_FINISH);
        inflateEnd(&stream);
        if(status!=Z_STREAM_END || stream.total_out!=size || stream.total_in!=n) return 0;
    }else return 0;
    return crc32(0,dst,size)==crc;
}
unsigned studioCRC(const uint8_t *data,unsigned length) {return crc32(0,data,length);}
int studioDeflate(const uint8_t *data,unsigned length,uint8_t *out,unsigned capacity) {
    z_stream stream{};
    if(deflateInit2(&stream,6,Z_DEFLATED,-MAX_WBITS,8,Z_DEFAULT_STRATEGY)!=Z_OK) return -1;
    stream.next_in=const_cast<Bytef*>(data);
    stream.avail_in=length;
    stream.next_out=out;
    stream.avail_out=capacity;
    int status=deflate(&stream,Z_FINISH);
    deflateEnd(&stream);
    return status==Z_STREAM_END ? int(stream.total_out) : -1;
}

int studioExpand(const uint8_t *src,unsigned length,uint8_t *dest,unsigned cap,unsigned *used){
    z_stream z{};
    if (!src || !dest || !used || cap>262144 || inflateInit2(&z,15+32)!=Z_OK) return -1;
    z.next_in=const_cast<Bytef*>(src);
    z.avail_in=length;
    z.next_out=dest;
    z.avail_out=cap;
    int status=inflate(&z,Z_FINISH);
    *used=static_cast<unsigned>(z.total_in);
    int size=status==Z_STREAM_END ? int(z.total_out) : -1;
    inflateEnd(&z);
    return size;
}

#if defined(__APPLE__)
#include <atomic>
#include <cstdio>
#include <cstring>

// LIEF's iOS default file logger opens /tmp/lief.log before its logging level
// can be changed. spdlog is built without exceptions and aborts on open failure.
// The build redirects only LIEF logging.cpp.o's fopen import to this adapter.
static std::atomic<unsigned> studioLogOpens{0};
static int discardLiefMessage(void *,const char *,int length) {return length;}
extern "C" FILE *studioLiefOpen(const char *path,const char *mode) {
    if (std::strcmp(path,"/tmp/lief.log")!=0) return std::fopen(path,mode);
    FILE *sink=funopen(&studioLogOpens,nullptr,discardLiefMessage,nullptr,nullptr);
    if (sink) ++studioLogOpens;
    return sink;
}
unsigned studioLiefLogOpens(void) {return studioLogOpens.load();}
#endif

#include "LoopText.hpp"

// Caller verifies the whole __text fingerprint before and after. The row
// objects and their ownership remain intact. Only the NSArray input changes.
extern "C" int studioAboutLayout(uint8_t *code,size_t size,int hide) {
    if(!code || (size!=0x1742fc && size!=0x2a389c) || (hide!=0 && hide!=1)) return 0;
    auto word=[&](size_t pc){return looptext::read(code+(pc-0x4000));};
    if(size==0x2a389c) {
        if(word(0x32320)!=0xf90213e0 || word(0x32330)!=0xf90217e0 ||
           word(0x32444)!=0x911083e2 || word(0x3244c)!=0x9409e595) return 0;
        const uint32_t last[]={0xf9021be0,0xf90217e0}, count[]={0x52800063,0x52800043};
        if(word(0x32438)!=last[1-hide] || word(0x32448)!=count[1-hide]) return 0;
        memcpy(code+(0x32438-0x4000),last+hide,4);
        memcpy(code+(0x32448-0x4000),count+hide,4);
        return 1;
    }
    // Three adjacent object stores, followed by arrayWithObjects:count:.
    if(word(0x1837c)!=0xf9020fe8 || word(0x18390)!=0xf90213e8 ||
       word(0x18624)!=0x911063e2 || word(0x1862c)!=0x94058aed) return 0;
    const uint32_t last[]={0xf90217e0,0xf90213e0}, count[]={0x52800063,0x52800043};
    if(word(0x18618)!=last[1-hide] || word(0x18628)!=count[1-hide]) return 0;
    // Place the final item immediately after the developer when hiding version.
    memcpy(code+(0x18618-0x4000),last+hide,4);
    memcpy(code+(0x18628-0x4000),count+hide,4);
    return 1;
}
