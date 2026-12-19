// Bounded recognition of ARM64 byte loops constructing UTF-8 constants.
// No calls into the image. Keep decoded values separate from writable literals.
#include <cstdint>
#include <cstring>
namespace looptext {
using Word=uint32_t;
static int slot(Word w,bool load) {
    unsigned base=(w>>5)&31;
    if(base!=29 && base!=31) return -1;
    w ^= load ? 0x400000 : 0;
    if((w&0xffc00000)==0xb9000000) return int(base*32768+512+4*((w>>10)&4095));
    if((w&0xffe00c00)==0xb8000000) return int(base*32768+512+(((w>>12)&511) ^ 256))-256;
    return -1;
}
static Word read(const uint8_t *p) {
    Word w;
    std::memcpy(&w,p,4);
    return w;
}
// Require a contiguous series of loads into the local copy. Accept scalar
// tails and full SIMD lanes. A missing byte makes the whole candidate invalid.
static bool copied(const uint8_t *begin,const uint8_t *end,unsigned src,unsigned n) {
    unsigned loaded=0,stored=0;
    unsigned pending[64]={};
    for(auto p=begin;p<end;p+=4) {
        Word w=read(p);
        if(p==begin && (w&0xffc003e0)==0xf90003e0 && (w&31)!=src) continue; // scheduled spill
        if((w&0xffc00000)==0xd1000000 || (w&0xffc00000)==0x91000000) continue;
        bool vector=(w&0x04000000)!=0;
        bool load=(w&0x400000)!=0;
        bool scaled=(w&0x3b000000)==0x39000000;
        if(!scaled && (w&0x3b200c00)!=0x38000000) return false;
        if(vector ? (w>>30 || !(w&0x800000)) : bool(w&0x800000)) return false;
        unsigned r=(w&31)+(vector?32:0),width=vector?16:1u<<(w>>30);
        if(load) {
            if(!scaled || ((w>>5)&31)!=src || width*((w>>10)&4095)!=loaded || pending[r]) return false;
            loaded+=width;
            pending[r]=width;
            if(r==src && loaded<n) return false;
        } else {
            if(pending[r]!=width) return false;
            pending[r]=0;
            stored+=width;
        }
    }
    return loaded==n && stored==n;
}
}
extern "C" unsigned studioLoopText(const uint8_t *code,size_t size,uint64_t codeVA,
                                   size_t *cursor,const uint8_t *pool,size_t count,
                                   uint64_t poolVA,size_t *offset,uint8_t *out,unsigned capacity,uint32_t *recipe) {
    using namespace looptext;
    if(!code || !cursor || !pool || !out || !offset || size<4 || *cursor>size) return 0;
    for(size_t i=*cursor;i<=size-4;i+=4) {
        if(i<128 || read(code+i)!=0x54fffdc1) continue; // b.ne back 18 words
        auto w=[&](int j){return read(code+i-72+j*4);};
        unsigned n=(w(17)>>10)&4095;
        if(n<3 || n>capacity || n>512 || n>count || (w(17)&0xffc003ff)!=0xf100013f ||
           w(15)!=0x91000529 || (w(16)&0xffc003ff)!=0x11000108) continue;
        // Track the byte and the three temporaries relative to the byte register.
        unsigned b=w(0)&31,t=b+1,r=b+2,u=b+3;
        auto op=[](Word base,unsigned d,unsigned a,unsigned m){return base|(m<<16)|(a<<5)|d;};
        if(b<12 || b>24 || (w(0)&0xfffffc00)!=0x38696800 ||
           w(2)!=(0x12000920|r) || w(3)!=op(0x1ac02000,t,t,r) ||
           w(5)!=op(0x4b000000,r,b-2,r) || w(6)!=op(0x1ac02400,r,u,r) ||
           w(7)!=op(0x2a000000,t,r,t) || w(9)!=op(0x4a000000,b,r,b) ||
           w(10)!=op(0x4a000000,b,b,t) || w(11)!=op(0x0b000000,b,8,b) ||
           w(13)!=op(0x4a000000,b,b,t) || (w(14)&0xfffffc1f)!=(0x38296800|b) ||
           (w(1)&31)!=t || (w(4)&31)!=u || (w(8)&31)!=r || (w(12)&31)!=t) continue;
        int slots[]={slot(w(12),true),slot(w(8),true),slot(w(1),true)};
        if(slots[2]!=slot(w(4),true) || slots[0]==slots[1] || slots[1]==slots[2] || slots[0]==slots[2]) continue;
        int start=(w(-3)&0xffc00000)==0x91000000 || (w(-3)&0xffc00000)==0xd1000000 ? -9 : -8;
        if(w(start+7)!=(0x52800100|(b-2)) && w(start+6)!=(0x52800100|(b-2))) continue;
        unsigned k[3]={};
        bool valid=true;
        for(int j=0;j<3;j++) {
            Word m=w(start+j*2),s=w(start+j*2+1);
            if((m&0xffffe000)!=0x52800000 || (s&31)!=(m&31) ||
               slots[j]<0 || slot(s,false)!=slots[j]) valid=false;
            k[j]=(m>>5)&255;
        }
        if(!valid) continue;
        for(int j=start-3;j>=-48 && size_t(80-4*j)<=i;j--) {
            Word page=w(j),add=w(j+1);
            unsigned src=page&31;
            if((page&0x9f000000)!=0x90000000 || src==31 ||
               add!=(0x91000000|(add&0x3ffc00)|(src<<5)|src) ||
               src==8 || src==9) continue;
            // A compiler may schedule the frame spill between counter setup
            // and the first source load. Accept only the exact dataflow.
            int z=j;
            auto pageLoad=[&](int pos){
                Word a=w(pos),l=w(pos+1),d=w(pos+2);
                return (a&0x9f00001f)==0x9000000a && (l&0xffc003ff)==0xf940014a && d==0xf940014a;
            };
            if(size_t(96-4*j)<=i && pageLoad(j-4) && (w(j-1)&0xffe00fff)==0xf80003aa) z-=4;
            else if(size_t(92-4*j)<=i && pageLoad(j-3) && (w(j+2)&0xffc003ff)==0xf90003ea && src!=10) z-=3;
            if(w(z-1)!=0xd2800009 || w(z-2)!=0x52800008) continue;
            if(!copied(code+i-72+(j+2)*4,code+i-72+start*4,src,n)) continue;
            int64_t pages=((page>>5&524287)*4+(page>>29&3));
            if(pages>=1048576) pages-=2097152;
            uint64_t pc=codeVA+i-72+j*4;
            uint64_t va=(pc&~uint64_t(4095))+pages*4096+((add>>10)&4095);
            if(va<poolVA || va-poolVA>count-n) continue;
            *offset=size_t(va-poolVA);
            unsigned step=(w(16)>>10)&4095;
            if(recipe) *recipe=k[0]|(k[1]<<8)|(k[2]<<16)|((step&255)<<24);
            for(unsigned x=0;x<n;x++) {
                unsigned shift=x&7;
                unsigned lane=(k[2]<<shift)|(k[2]>>(8-shift));
                out[x]=uint8_t(((pool[*offset+x]^k[1]^lane)+step*x)^k[0]);
            }
            *cursor=i+4;
            return n;
        }
    }
    *cursor=size;
    return 0;
}

// Emit a single fixed-size label. Code and caller-supplied lengths stay intact.
extern "C" int studioEncodeLabel(uint32_t recipe,const uint8_t *text,size_t size,
                                 uint8_t *dst,size_t capacity) {
    if(!text || !dst || size!=capacity || size<3 || size>512) return 0;
    unsigned first=recipe&255, second=(recipe>>8)&255;
    unsigned seed=(recipe>>16)&255, stride=recipe>>24;
    for(unsigned i=0;i<size;i++) {
        unsigned shift=i&7;
        unsigned lane=(seed<<shift)|(seed>>(8-shift));
        dst[i]=uint8_t(((text[i]^first)-stride*i)^second^lane);
    }
    return 1;
}
