#pragma once
#include "accounts.hpp"
#include "header.hpp"
#include "state.hpp"
#include <boost/json/object.hpp>
#include <filesystem>

namespace n42 {
// A checked copy of the state after block `height`, with the certified header of the block after it.
struct Bundle {
    uint64_t height;
    Accounts accounts;
    StateTree tree;
    codec::Data block, next, certificate; // The certificate commits `next`.
    std::vector<codec::Data> headers;     // From the one of `next` down, for at most 256 blocks before it.
};
// Reads an n42-cp1-bundle/2 against this node's own genesis. Writes nothing. Throws std::runtime_error with the reason
// for a refusal.
Bundle read_bundle(const std::filesystem::path& directory, const boost::json::object& genesis);
}
