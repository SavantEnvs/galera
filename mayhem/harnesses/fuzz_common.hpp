// Shared bits for the galera fuzz harnesses.
#ifndef GALERA_FUZZ_COMMON_HPP
#define GALERA_FUZZ_COMMON_HPP
#include <cstddef>
#include <cstdint>
#include <string>
#include "gu_conf.h"

// Galera logs every rejected input at ERROR/WARN; drop the log lines so fuzzing stays fast.
// Set once in LLVMFuzzerInitialize and never changed by an input.
static void fuzz_quiet_log(int, const char*) {}
static inline void fuzz_init_log() { gu_conf_set_log_callback(fuzz_quiet_log); }
#endif
