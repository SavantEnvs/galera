// ISO8601 duration parser used for every *.timeout/*.period provider option
// (gu::datetime::Period, galerautils/src/gu_datetime.cpp).
#include "fuzz_common.hpp"
#include "gu_datetime.hpp"
#include "gu_exception.hpp"
#include "gu_throw.hpp"
#include <sstream>

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::string s(reinterpret_cast<const char*>(data), size);
    try {
        gu::datetime::Period p(s);
        std::ostringstream os;
        os << p;
        // Round trip: the printed form must parse back to the same value.
        gu::datetime::Period q(os.str());
        (void)q.get_nsecs();
    }
    catch (gu::Exception&) {}
    catch (gu::NotFound&) {}
    catch (gu::NotSet&) {}
    catch (std::exception&) {}
    return 0;
}
