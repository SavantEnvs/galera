// GCS state-exchange message parser and quorum computation, as gcs_group.cpp runs them on
// state messages from every member after a configuration change
// (gcs_state_msg_read + gcs_state_msg_snprintf + gcs_state_msg_get_quorum, gcs/src/gcs_state_msg.cpp).
#include "fuzz_common.hpp"
#include "gcs_state_msg.hpp"
#include "gu_exception.hpp"
#include <vector>

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Input: a sequence of messages, each preceded by a 2-byte little-endian length.
    std::vector<gcs_state_msg_t*> msgs;
    size_t off = 0;
    while (off + 2 <= size && msgs.size() < 16) {
        size_t len = data[off] | (size_t(data[off + 1]) << 8);
        off += 2;
        if (len > size - off) len = size - off;
        std::vector<uint8_t> m(data + off, data + off + len);
        off += len;
        gcs_state_msg_t* st = gcs_state_msg_read(m.data(), m.size());
        if (st) {
            // gcs_group.cpp prints every state message right after reading it.
            char str[1024];
            gcs_state_msg_snprintf(str, sizeof(str), st);
            msgs.push_back(st);
        }
    }
    if (!msgs.empty()) {
        gcs_state_quorum_t quorum;
        try {
            gcs_state_msg_get_quorum(const_cast<const gcs_state_msg_t**>(msgs.data()),
                                     msgs.size(), &quorum);
        } catch (gu::Exception&) {}
    }
    for (size_t i = 0; i < msgs.size(); ++i) gcs_state_msg_destroy(msgs[i]);
    return 0;
}
