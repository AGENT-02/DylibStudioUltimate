#include "Engine.cpp"
#include <cassert>
#include <iostream>
#include <random>
int main(){
    uint32_t f[48]={0xfeedfacf,0x100000c,2,6,1,152};
    f[8]=25;f[9]=152;f[20]=192;f[24]=1;
    memcpy(f+26,"__text",6);
    f[36]=8;f[38]=184;
    f[46]=0x11001c00;f[47]=0xd65f03c0;
    auto run=[&](size_t n){return std::string(inspectBytes((uint8_t*)f,n));};
    auto s=run(sizeof f);
    assert(s.find("w0 = w0 + 7")!=s.npos && s.find("ret")!=s.npos);
    for(size_t i=4;i<sizeof f;i++) assert(run(i).find("Stopped")!=s.npos);
    std::mt19937 rng(42);
    for(int i=0;i<5000;i++){
        auto& slot=f[1+rng()%47];
        auto saved=slot;
        slot=rng();run(sizeof f);slot=saved;
    }
    std::cout<<s<<"PASS: ADD/RET, 188 truncations, 5000 mutations\n";
}
