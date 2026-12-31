#pragma once
#include "execution.hpp"
#include <boost/json/object.hpp>
#include <functional>
#include <istream>

namespace n42 {
struct RecordingStats {
    size_t blocks{}, certificates{}, transactions{};
};

// A10 commits each block's execution in the next header. The tip has no child.
using BlockVisitor = std::function<bool(const Header&, const Header*, std::span<const codec::Data>,
                                        std::span<const Reward>)>;
std::optional<RecordingStats> verify_recording(const boost::json::object& genesis, std::istream& input,
                                                codec::Bytes expected_head, const BlockVisitor& visit = {});

// With a verified checkpoint, the first body must match its certified header, and `older` tells of the blocks before it.
// The transactions of a block that was `executed` before are only checked against its header.
bool verify_local_chain(const boost::json::object& genesis, const Header& zero, std::span<const codec::Data> blocks,
                        const codec::Hash& head, const BlockVisitor& visit, const codec::Hash* saved = nullptr,
                        const OlderAncestor& older = {}, const std::function<bool(const codec::Hash&)>& executed = {});

class PeerSocket;
// Stage visitor effects privately until the complete range matches a trusted head.
// With an anchor, require its hash and a verified commit on block count - 1 or a linked descendant.
// Optional RLP headers include the prior trusted tip. Discard changes on failure.
std::optional<RecordingStats> verify_range(const boost::json::object& genesis, std::span<const int> ranges, uint64_t count,
                                           codec::Bytes expected_head, const BlockVisitor& visit, PeerSocket* yamux = nullptr,
                                           uint64_t available = UINT64_MAX, std::vector<codec::Data>* headers = nullptr,
                                           uint64_t anchor = 0);
}
