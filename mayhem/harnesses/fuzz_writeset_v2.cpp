// Legacy (protocol v1/v2) write set deserializer with its key list
// (galera::WriteSet::unserialize + KeyOS, galera/src/write_set.cpp, key_os.hpp).
#include "fuzz_common.hpp"
#include "write_set.hpp"
#include "gu_exception.hpp"
#include <sstream>
#include <vector>

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1) return -1;
    int const version = 1 + (data[0] & 1); // WriteSet supports versions 1 and 2
    std::vector<gu::byte_t> copy(data + 1, data + size);
    try {
        galera::WriteSet ws(version);
        ws.unserialize(copy.data(), copy.size(), 0);
        galera::WriteSet::KeySequence ks;
        ws.get_keys(ks);
        std::ostringstream os;
        for (size_t i = 0; i < ks.size(); ++i) os << ks[i];
    }
    catch (gu::Exception&) {}
    catch (std::exception&) {}
    return 0;
}
