#pragma once
#include "choice.hpp"
#include <boost/json/fwd.hpp>
#include <chrono>

namespace n42::cl {
// The Engine API of an execution client on this host. Every call throws when no usable answer comes.
class Execution {
    uint16_t port;
    std::array<unsigned char, 32> secret;
    std::chrono::milliseconds limit;
    boost::json::object call(std::string_view method, boost::json::array params) const;

public:
    struct Answer {
        Choice::PayloadStatus status;
        std::optional<Hash> latest_valid;
    };
    // The API gives newPayload eight seconds.
    Execution(uint16_t port, std::array<unsigned char, 32> secret, std::chrono::milliseconds limit = std::chrono::seconds(8))
        : port(port), secret(secret), limit(limit) {}
    Answer new_payload(const Schema&, const Value& payload, const Value& commitments, const Hash& parent_root,
                       const Value& requests) const;
    Answer forkchoice(const Hash& head, const Hash& safe, const Hash& finalized, bool gloas) const;
};
}
