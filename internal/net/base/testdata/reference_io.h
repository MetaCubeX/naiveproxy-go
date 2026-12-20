// Length-prefixed strings shared by the test-only Chromium harnesses.
#pragma once
#include <cstdio>
#include <string>
#include <string_view>
#include <cstdint>
inline bool read_string(std::string& s){
 uint32_t n;
 if(fread(&n,4,1,stdin)!=1)return false;
 s.resize(n);
 return fread(s.data(),1,n,stdin)==n;
}
inline void put_string(std::string_view s){
 uint32_t n=s.size();
 fwrite(&n,4,1,stdout);
 fwrite(s.data(),1,n,stdout);
}
