// GMCast handshake/topology message parser: the first bytes gcomm reads from any TCP peer
// (gcomm::gmcast::Message::unserialize, gcomm/src/gmcast_message.hpp).
#include "fuzz_common.hpp"
#include "gmcast_message.hpp"
#include "gu_exception.hpp"
#include <vector>

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    try {
        gcomm::gmcast::Message msg;
        msg.unserialize(data, size, 0);
        std::vector<gu::byte_t> out(msg.serial_size());
        msg.serialize(out.data(), out.size(), 0);
        gcomm::gmcast::Message back;
        back.unserialize(out.data(), out.size(), 0);
    }
    catch (gu::Exception&) {}
    catch (std::exception&) {}
    return 0;
}
