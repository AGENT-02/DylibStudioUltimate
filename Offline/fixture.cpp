#include "Engine.cpp"
#include <fstream>
#include <cassert>
#include <iostream>
int main(int argc,char **argv) {
    assert(argc==2);
    std::ifstream in(argv[1],std::ios::binary);
    std::string bytes((std::istreambuf_iterator<char>(in)),{});
    std::string report=inspectBytes((const uint8_t*)bytes.data(),bytes.size());
    std::cout<<report;
    assert(report.find("w0 = w0 + 7")!=std::string::npos);
    assert(report.find("ret\n")!=std::string::npos);
    assert(report.find("Stopped")==std::string::npos);
    std::cout<<"PASS: compiled plus_seven expression and return\n";
}
