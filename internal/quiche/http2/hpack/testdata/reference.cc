// Test-only driver for the original QUICHE HPACK table.
#include "quiche/http2/hpack/hpack_header_table.h"
#include "quiche/quic/core/qpack/qpack_static_table.h"
#include <iostream>
#include <string>

int main() {
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);
  spdy::HpackHeaderTable t;
  const auto &qs = quic::ObtainQpackStaticTable();
  const auto &hs = spdy::ObtainHpackStaticTable();
  std::cout << hs.GetStaticEntries().size() << ',' << qs.GetStaticEntries().size() << '\n';
  std::string name,value;
  size_t mode, limit;
  while (std::cin >> mode >> limit >> name >> value) {
    switch (mode) {
      case 0: t.SetSettingsHeaderTableSize(limit); break;
      case 1: t.SetMaxSize(limit); break;
      case 2: t.TryAddEntry(name,value); break;
      default: break;
    }
    std::cout << t.settings_size_bound() << ',' << t.max_size() << ',' << t.size()
      << ',' << t.GetByName(name) << ',' << t.GetByNameAndValue(name,value);
    spdy::HpackHeaderTable::DynamicEntryTable::iterator begin, end;
    t.EvictionSet(name,value,&begin,&end);
    for (; begin != end; ++begin) std::cout << ',' << begin->added_index();
    std::cout << '\n';
  }
}
