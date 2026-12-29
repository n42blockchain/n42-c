#pragma once
#include "execution.hpp"
#include "transaction.hpp"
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
// If supplied, history provides the first headers_only rows before input.
// Through headers_only, require bare headers and pass empty body spans to the visitor.
// unexpected_height holds the decoded block number if it differs from the history row.
// failed_row reports the 1-based history row under verification on failure, otherwise zero.
std::optional<RecordingStats> verify_recording(const boost::json::object& genesis, std::istream& input,
                                                codec::Bytes expected_head, const BlockVisitor& visit = {},
                                                uint64_t headers_only = 0, std::istream* history = nullptr,
                                                uint64_t* failed_row = nullptr,
                                                std::optional<uint64_t>* unexpected_height = nullptr, unsigned frame_threads = 0);

// Spares a voter the second check of a body and the second recovery of its senders.
struct SharedWork {
    unsigned threads;
    std::function<bool(codec::Bytes)> checked; // These exact block bytes passed before. The visitor gets no body then.
    std::vector<Signed> senders; // Of the body that the visitor gets.
    bool unexecuted{}; // Leave out senders and, with frame roots, the transaction copies.
    bool header_vote{}; // Chain 1220 only. The record carries just the header.
};

// With a verified checkpoint, the first body must match its certified header, and `older` tells of the blocks before it.
bool verify_local_chain(const boost::json::object& genesis, const Header& zero, std::span<const codec::Data> blocks,
                        const codec::Hash& head, const BlockVisitor& visit, const codec::Hash* saved = nullptr,
                        const OlderAncestor& older = {}, SharedWork* shared = nullptr, unsigned frame_threads = 0);
bool verify_local_chain(const boost::json::object& genesis, const Header& zero, std::span<const codec::Bytes> blocks,
                        const codec::Hash& head, const BlockVisitor& visit, const codec::Hash* saved = nullptr,
                        const OlderAncestor& older = {}, SharedWork* shared = nullptr, unsigned frame_threads = 0);

class PeerSocket;
// Stage visitor effects privately until the complete range matches a trusted head.
// With an anchor height, require that hash there and a verified commit QC on the penultimate block.
// Optional RLP headers include the prior trusted tip. Discard changes on failure.
std::optional<RecordingStats> verify_range(const boost::json::object& genesis, std::span<const int> ranges, uint64_t count,
                                           codec::Bytes expected_head, const BlockVisitor& visit, PeerSocket* yamux = nullptr,
                                           uint64_t available = UINT64_MAX, std::vector<codec::Data>* headers = nullptr,
                                           uint64_t anchor = 0);
}
