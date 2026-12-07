// grastate.dat parser: node UUID / seqno / safe_to_bootstrap read at provider startup
// (galera::SavedState, galera/src/saved_state.cpp).
#include "fuzz_common.hpp"
#include "saved_state.hpp"
#include "gu_exception.hpp"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

static std::string g_path;

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    fuzz_init_log();
    const char* t = getenv("TMPDIR");
    std::string tmpl = std::string(t && *t ? t : "/tmp") + "/galera-fuzz-XXXXXX";
    char* d = mkdtemp(&tmpl[0]);
    if (!d) abort();
    g_path = std::string(d) + "/grastate.dat";
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Fresh state file per input; the constructor locks and may rewrite it.
    FILE* f = fopen(g_path.c_str(), "wb");
    if (!f) abort();
    fwrite(data, 1, size, f);
    fclose(f);
    try {
        galera::SavedState st(g_path);
        wsrep_uuid_t u;
        wsrep_seqno_t s;
        bool b;
        st.get(u, s, b);
    }
    catch (gu::Exception&) {}
    catch (std::exception&) {}
    unlink(g_path.c_str());
    return 0;
}
