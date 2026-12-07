// galera.cache ring-buffer recovery: preamble parse and buffer-header scan of an on-disk cache
// left by a previous run (gcache::GCache with gcache.recover=yes, gcache_rb_store.cpp).
#include "fuzz_common.hpp"
#include "GCache.hpp"
#include "gu_config.hpp"
#include "gu_exception.hpp"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>
#include <dirent.h>

static std::string g_dir;
static const size_t RB_SIZE = 1 << 16; // gcache.size the cache is opened with

static void clean_dir()
{
    DIR* d = opendir(g_dir.c_str());
    if (!d) return;
    while (struct dirent* e = readdir(d)) {
        std::string n(e->d_name);
        if (n == "." || n == "..") continue;
        unlink((g_dir + "/" + n).c_str());
    }
    closedir(d);
}

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    fuzz_init_log();
    const char* t = getenv("TMPDIR");
    std::string tmpl = std::string(t && *t ? t : "/tmp") + "/galera-fuzz-XXXXXX";
    char* d = mkdtemp(&tmpl[0]);
    if (!d) abort();
    g_dir = d;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // The ring buffer file is gcache.size bytes plus its preamble; a longer file is not a cache
    // this configuration would open, so reject it.
    if (size > RB_SIZE) return -1;
    clean_dir();
    std::string const path(g_dir + "/galera.cache");
    FILE* f = fopen(path.c_str(), "wb");
    if (!f) abort();
    fwrite(data, 1, size, f);
    fclose(f);
    try {
        gu::Config cfg;
        gcache::GCache::register_params(cfg);
        cfg.set("gcache.dir", g_dir);
        cfg.set("gcache.name", path);
        cfg.set("gcache.size", RB_SIZE);
        cfg.set("gcache.page_size", RB_SIZE);
        cfg.set("gcache.recover", "yes");
        gcache::GCache gc(nullptr, cfg, g_dir);
        gcache::seqno_t const lo(gc.seqno_min());
        if (lo > 0) {
            for (gcache::seqno_t s = lo; s < lo + 64; ++s) {
                ssize_t sz;
                try { (void)gc.seqno_get_ptr(s, sz); } catch (gu::NotFound&) { break; }
            }
        }
    }
    catch (gu::Exception&) {}
    catch (gu::NotFound&) {}
    catch (gu::NotSet&) {}
    catch (std::exception&) {}
    clean_dir();
    return 0;
}
