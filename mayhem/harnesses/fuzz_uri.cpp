// URI parser used for gcomm:// cluster addresses, IST/SST receive addresses and listen addresses
// (gu::URI, galerautils/src/gu_uri.cpp).
#include "fuzz_common.hpp"
#include "gu_uri.hpp"
#include "gu_exception.hpp"
#include "gu_throw.hpp"

extern "C" int LLVMFuzzerInitialize(int*, char***) { fuzz_init_log(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::string s(reinterpret_cast<const char*>(data), size);
    try {
        gu::URI u(s, true);
        (void)u.to_string();
        try { (void)u.get_scheme(); } catch (gu::NotSet&) {}
        try { (void)u.get_host(); }   catch (gu::NotSet&) {}
        try { (void)u.get_port(); }   catch (gu::NotSet&) {}
        try { (void)u.get_user(); }   catch (gu::NotSet&) {}
        try { (void)u.get_path(); }   catch (gu::NotSet&) {}
        try { (void)u.get_fragment(); } catch (gu::NotSet&) {}
        const gu::URI::AuthorityList& al(u.get_authority_list());
        for (gu::URI::AuthorityList::const_iterator i = al.begin(); i != al.end(); ++i) {
            try { (void)i->host(); } catch (gu::NotSet&) {}
            try { (void)i->port(); } catch (gu::NotSet&) {}
            try { (void)i->user(); } catch (gu::NotSet&) {}
        }
        const gu::URIQueryList& ql(u.get_query_list());
        for (gu::URIQueryList::const_iterator i = ql.begin(); i != ql.end(); ++i) {
            try { (void)u.get_option(i->first); } catch (gu::NotFound&) {}
        }
    }
    catch (gu::Exception&) {}
    catch (gu::NotFound&) {}
    catch (gu::NotSet&) {}
    catch (std::exception&) {}
    return 0;
}
