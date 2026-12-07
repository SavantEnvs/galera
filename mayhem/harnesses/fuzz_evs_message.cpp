// EVS (extended virtual synchrony) wire message parser: every gcomm datagram from a peer is
// decoded here before the EVS state machine sees it
// (gcomm::evs::Proto::unserialize_message, gcomm/src/evs_proto.cpp + evs_message2.cpp).
#include "fuzz_common.hpp"
#include "evs_proto.hpp"
#include "evs_message2.hpp"
#include "gu_exception.hpp"
#include <sstream>
#include <vector>

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    try {
        gu::Buffer buf(data, data + size);
        gcomm::Datagram dg(buf);
        gcomm::UUID source(NULL, 0);
        std::pair<std::unique_ptr<gcomm::evs::Message>, size_t> r(
            gcomm::evs::Proto::unserialize_message(source, dg));
        if (r.first) {
            std::ostringstream os;
            os << *r.first;
        }
    }
    catch (gu::Exception&) {}
    catch (std::exception&) {}
    return 0;
}
