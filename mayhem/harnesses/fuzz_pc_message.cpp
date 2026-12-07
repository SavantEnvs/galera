// PC (primary component) wire message parser: state/install/user messages from peers
// (gcomm::pc::Message::unserialize + NodeMap, gcomm/src/pc_message.hpp).
#include "fuzz_common.hpp"
#include "pc_message.hpp"
#include "gu_exception.hpp"
#include <sstream>
#include <vector>

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    try {
        gcomm::pc::Message msg;
        msg.unserialize(data, size, 0);
        std::ostringstream os;
        os << msg;
        std::vector<gu::byte_t> out(msg.serial_size());
        msg.serialize(out.data(), out.size(), 0);
        gcomm::pc::Message back;
        back.unserialize(out.data(), out.size(), 0);
    }
    catch (gu::Exception&) {}
    catch (std::exception&) {}
    return 0;
}
