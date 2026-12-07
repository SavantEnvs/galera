// Replicated write set deserializer, as every node runs it on actions from peers
// (galera::WriteSetIn: write_set_ng.cpp header + checksum, key_set.cpp, data_set.hpp, gu_rset.cpp).
#include "fuzz_common.hpp"
#include "write_set_ng.hpp"
#include "gu_exception.hpp"
#include <sstream>
#include <vector>

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Copy so the buffer is suitably aligned as it is when it comes out of gcache.
    std::vector<gu::byte_t> copy(data, data + size);
    gu::Buf buf = { copy.data(), static_cast<ssize_t>(size) };
    try {
        // Default threshold, as trx_handle.hpp uses: inputs under SIZE_THRESHOLD (4 MiB) are
        // checksummed in the foreground, and that is what parses the data/unordered sets
        // (write_set_ng.cpp init/checksum). st = 0 would skip both.
        galera::WriteSetIn ws;
        ws.read_buf(buf);
        ws.verify_checksum();
        std::ostringstream os;
        const galera::KeySetIn& ks(ws.keyset());
        ks.rewind();
        for (int i = 0; i < ks.count(); ++i) {
            const galera::KeySet::KeyPart& kp(ks.next());
            os << kp;
        }
        const galera::DataSetIn& ds(ws.dataset());
        ds.rewind();
        for (int i = 0; i < ds.count(); ++i) (void)ds.next();
        const galera::DataSetIn& us(ws.unrdset());
        us.rewind();
        for (int i = 0; i < us.count(); ++i) (void)us.next();
        if (ws.annotated()) ws.write_annotation(os);
    }
    catch (gu::Exception&) {}
    catch (std::exception&) {}
    return 0;
}
