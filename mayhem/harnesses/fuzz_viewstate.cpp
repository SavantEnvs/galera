// gvwstate.dat parser: the saved primary-component view read at startup
// (gcomm::ViewState::read_stream, gcomm/src/view.cpp).
#include "fuzz_common.hpp"
#include "gcomm/view.hpp"
#include "gu_config.hpp"
#include "gu_exception.hpp"
#include <sstream>

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::string s(reinterpret_cast<const char*>(data), size);
    try {
        gu::Config conf;
        gcomm::UUID uuid;
        gcomm::View view;
        gcomm::ViewState vs(uuid, view, conf);
        std::istringstream is(s);
        vs.read_stream(is);
        std::ostringstream os;
        vs.write_stream(os);
        os << view;
    }
    catch (gu::Exception&) {}
    catch (gu::NotFound&) {}
    catch (gu::NotSet&) {}
    catch (std::exception&) {}
    return 0;
}
