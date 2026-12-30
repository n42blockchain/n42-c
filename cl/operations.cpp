#include "operations.hpp"
#include <algorithm>
#include <boost/endian/conversion.hpp>

namespace n42::cl {
using boost::endian::load_little_u64;

// BeaconState field positions shared by Fulu and Gloas.
enum { slot = 2, latest_header = 4, validators = 11, pending_deposits = 34, proposer_lookahead = 37 };

bool process_deposit_request(const Schema& types, Value& state, Value request) {
    auto& pending = state.children[pending_deposits].children;
    if (pending.size() >= types.at("PendingDeposits").limit) return false;
    request.children.back() = state.children[slot]; // Replace request index with deposit slot.
    pending.push_back(std::move(request));
    return true;
}

bool process_block_header(const Schema& types, Value& state, const Value& block) {
    auto& s = state.children;
    auto& b = block.children;
    auto& header = s[latest_header];
    auto current = load_little_u64(s[slot].bytes.data());
    auto proposer = load_little_u64(b[1].bytes.data());
    auto& lookahead = s[proposer_lookahead].bytes; // Two epochs of packed indices.
    if (b[0].bytes != s[slot].bytes || current <= load_little_u64(header.children[0].bytes.data()) ||
        proposer != load_little_u64(lookahead.data() + 8 * (current % (lookahead.size() / 16))) ||
        proposer >= s[validators].children.size() || s[validators].children[proposer].children[3].bytes[0] ||
        !std::ranges::equal(b[2].bytes, root(types.at("BeaconBlockHeader"), header))) return false;
    auto body = root(types.at("BeaconBlockBody"), b[4]);
    header.children = {b[0], b[1], b[2], Value{Data(32), {}}, Value{Data(body.begin(), body.end()), {}}};
    return true;
}
}
