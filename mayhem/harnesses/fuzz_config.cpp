// Provider options string parser ("key=val; key=val" with escapes) and typed getters
// (gu::Config::parse / gu::Config::get<T>, galerautils/src/gu_config.cpp, gu_utils.c).
#include "fuzz_common.hpp"
#include "gu_config.hpp"
#include "gu_exception.hpp"
#include "gu_throw.hpp"

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::string s(reinterpret_cast<const char*>(data), size);
    try {
        std::vector<std::pair<std::string, std::string> > kv;
        gu::Config::parse(kv, s);
        gu::Config conf;
        for (size_t i = 0; i < kv.size(); ++i) {
            try {
                if (!conf.has(kv[i].first)) conf.add(kv[i].first);
                conf.set(kv[i].first, kv[i].second);
            } catch (gu::Exception&) { continue; }
            const std::string& k(kv[i].first);
            try { (void)conf.get<long long>(k); } catch (gu::Exception&) {} catch (gu::NotSet&) {} catch (gu::NotFound&) {}
            try { (void)conf.get<int>(k); }       catch (gu::Exception&) {} catch (gu::NotSet&) {} catch (gu::NotFound&) {}
            try { (void)conf.get<bool>(k); }      catch (gu::Exception&) {} catch (gu::NotSet&) {} catch (gu::NotFound&) {}
            try { (void)conf.get<double>(k); }    catch (gu::Exception&) {} catch (gu::NotSet&) {} catch (gu::NotFound&) {}
            try { (void)conf.get<size_t>(k); }    catch (gu::Exception&) {} catch (gu::NotSet&) {} catch (gu::NotFound&) {}
        }
        std::ostringstream os;
        os << conf;
    }
    catch (gu::Exception&) {}
    catch (gu::NotFound&) {}
    catch (gu::NotSet&) {}
    catch (std::exception&) {}
    return 0;
}
