// GCS group protocol handlers: the messages every node takes from its peers and feeds into
// gcs_group_t, dispatched as gcs_core.cpp core_msg_recv() does
// (gcs_group_handle_{uuid,state,last,vote,join,sync,act}_msg, gcs/src/gcs_group.cpp).
//
// Input: byte 0 picks the component (members 1..4, own index, primary or not); then records
//   [type:1][sender:1][len:2 LE][payload:len] ... each delivered to its handler.
// Only peers' messages carry fuzzed bytes. A message from this node itself (sender == my_idx) is
// one the local node wrote, so it is never taken from the input:
//  - its STATE_MSG is the one gcs_core.cpp core_handle_uuid_msg() writes with
//    gcs_group_get_state() + gcs_state_msg_write() when the state UUID arrives; the record's
//    payload is ignored and that buffer is delivered instead;
//  - its LAST/VOTE/JOIN/SYNC/ACTION come from local API calls (gcs_set_last_applied, gcs_vote,
//    gcs_join, ...), e.g. gcs_vote() only sends code 0 or one with bit 63 set; they are skipped.
// The STATE_UUID handler only takes the representative's (index 0) 16-byte UUID, which is any
// value for a remote or local sender alike, so it stays fuzzed.
// A fresh gcs_group_t (no gcache, as gcs_group_test.cpp builds it) is made per input and destroyed
// at the end, so no state carries over between inputs. The gu::Config is filled once in
// LLVMFuzzerInitialize with the registered defaults and only read afterwards.
#include "fuzz_common.hpp"
#include "gcs_group.hpp"
#include "gcs_comp_msg.hpp"
#include "gcs_act_proto.hpp"
#include "gcs_code_msg.hpp"
#include "gcs_state_msg.hpp"
#include "gu_config.hpp"
#include "gu_exception.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

static gu::Config* cnf;

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    fuzz_init_log();
    cnf = new gu::Config();
    gcs_group::register_params(*cnf);
    return 0;
}

static const gcs_msg_type_t types[] = {
    GCS_MSG_STATE_UUID, GCS_MSG_STATE_MSG, GCS_MSG_LAST, GCS_MSG_VOTE,
    GCS_MSG_JOIN, GCS_MSG_SYNC, GCS_MSG_ACTION, GCS_MSG_COMPONENT
};

static void deliver_comp(gcs_group_t* group, bool prim, int my_idx, int n)
{
    gcs_comp_msg_t* comp = gcs_comp_msg_new(prim, false, my_idx, n, 0);
    if (!comp) return;
    for (int j = 0; j < n; ++j) {
        char id[GCS_COMP_MEMB_ID_MAX_LEN + 1];
        snprintf(id, sizeof(id), "node%d", j);
        gcs_comp_msg_add(comp, id, j);
    }
    gcs_group_handle_comp_msg(group, comp);
    gcs_comp_msg_delete(comp);
}

// What core_handle_uuid_msg() sends as this node's state message.
static void local_state_msg(const gcs_group_t* group, std::vector<uint8_t>& out)
{
    out.clear();
    gcs_state_msg_t* const state = gcs_group_get_state(group);
    if (!state) return;
    out.resize(gcs_state_msg_len(state));
    gcs_state_msg_write(out.data(), state);
    gcs_state_msg_destroy(state);
}

static void one_input(gcs_group_t* group, const uint8_t* data, size_t size)
{
    std::vector<uint8_t> own_state;  // this node's pending state message, if any
    int  const n      = 1 + (data[0] & 3);
    int  const my_idx = (data[0] >> 2 & 3) % n;
    bool const prim   = data[0] & 0x10;
    deliver_comp(group, prim, my_idx, n);

    size_t off = 1;
    while (off + 4 <= size) {
        gcs_msg_type_t const type = types[data[off] % (sizeof(types) / sizeof(types[0]))];
        size_t len = data[off + 2] | (size_t(data[off + 3]) << 8);
        int const sender = data[off + 1];
        off += 4;
        if (len > size - off) len = size - off;
        // Own heap copy per message, as the backend hands over a received buffer.
        std::vector<uint8_t> buf(data + off, data + off + len);
        off += len;

        if (type == GCS_MSG_COMPONENT) {
            // A new view: payload byte 0 picks it as byte 0 of the input does.
            uint8_t const c = len ? buf[0] : 0;
            int const nn = 1 + (c & 3);
            deliver_comp(group, c & 0x10, (c >> 2 & 3) % nn, nn);
            own_state.clear();  // a new view restarts the state exchange
            continue;
        }
        if (group->num <= 0) continue;
        // The backend only delivers messages from members of the current component.
        int const sidx = sender % group->num;
        bool const own = (sidx == group->my_idx);
        if (own && type != GCS_MSG_STATE_UUID && type != GCS_MSG_STATE_MSG) continue;
        if (own && type == GCS_MSG_STATE_MSG) {
            if (own_state.empty()) continue;  // not sent yet (no UUID received)
            buf.swap(own_state);              // sent once
            own_state.clear();
            len = buf.size();
        }
        gcs_recv_msg_t msg(buf.data(), len, len, sidx, type);

        switch (type) {
        case GCS_MSG_STATE_UUID:  // core_handle_uuid_msg
            if (GCS_GROUP_WAIT_STATE_UUID == gcs_group_state(group) &&
                GCS_GROUP_WAIT_STATE_MSG == gcs_group_handle_uuid_msg(group, &msg))
                local_state_msg(group, own_state);
            break;
        case GCS_MSG_STATE_MSG:   // core_handle_state_msg
            if (GCS_GROUP_WAIT_STATE_MSG == gcs_group_state(group))
                gcs_group_handle_state_msg(group, &msg);
            break;
        case GCS_MSG_LAST:        // core_handle_last_msg asserts 8 <= size <= CodeMsg size
            if (gcs_group_is_primary(group) && len >= sizeof(uint64_t) &&
                len <= size_t(gcs::core::CodeMsg::serial_size()))
                gcs_group_handle_last_msg(group, &msg);
            break;
        case GCS_MSG_VOTE:        // core_handle_vote_msg asserts size >= CodeMsg size
            if (len >= size_t(gcs::core::CodeMsg::serial_size()))
                gcs_group_handle_vote_msg(group, &msg);
            break;
        case GCS_MSG_JOIN:        // core_msg_to_action, primary only
            if (GCS_GROUP_PRIMARY == gcs_group_state(group))
                gcs_group_handle_join_msg(group, &msg);
            break;
        case GCS_MSG_SYNC:
            if (GCS_GROUP_PRIMARY == gcs_group_state(group))
                gcs_group_handle_sync_msg(group, &msg);
            break;
        case GCS_MSG_ACTION: {    // core_handle_act_msg
            // Own fragments (skipped above) are matched against the local send FIFO by gcs_core,
            // not parsed from a peer. core drops a fragment whose header won't parse.
            if (!gcs_group_is_primary(group)) break;
            gcs_act_frag_t frg;
            if (gcs_act_proto_read(&frg, buf.data(), len)) break;
            gcs_act_rcvd rcvd;
            ssize_t const ret = gcs_group_handle_act_msg(group, &frg, &msg, &rcvd, true);
            if (ret > 0) ::free(const_cast<void*>(rcvd.act.buf));  // gcs_gcache_malloc, no cache
            break;
        }
        default: break;
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1) return -1;
    gcs_group_t* group = new gcs_group(*cnf, NULL, "node0", "127.0.0.1:4567", GCS_PROTO_MAX, 10, 1);
    try { one_input(group, data, size); }
    catch (gu::Exception&) {}
    catch (std::exception&) {}
    delete group;
    return 0;
}
