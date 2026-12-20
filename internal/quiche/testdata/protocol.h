// Little-endian differential test I/O. All inputs are test-controlled.
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include "absl/strings/string_view.h"
namespace {
template <typename T> T get() {
  T x;
  if(std::fread(&x,sizeof(T),1,stdin)!=1)std::abort();
  return x;
}
template <typename T> void put(T x) {
  if(std::fwrite(&x,sizeof(T),1,stdout)!=1)std::abort();
}
std::string getString(){
  std::string s(get<uint32_t>(),'\0');
  if(std::fread(s.data(),1,s.size(),stdin)!=s.size())std::abort();
  return s;
}
void putString(absl::string_view s){
  put<uint32_t>(s.size());
  if(std::fwrite(s.data(),1,s.size(),stdout)!=s.size())std::abort();
}

}
