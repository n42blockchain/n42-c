#pragma once
#include "accounts.hpp"
#include <boost/json.hpp>
#include <evmc/evmc.h>
#include <memory>

namespace n42 {
// The text of Error(string), with only plain characters, or nothing.
std::string revert_reason(codec::Bytes output);

// Runs one transaction with evmone and keeps each call in it, as geth's callTracer writes them.
class Tracer : public evmc_vm {
    std::unique_ptr<evmc_vm, void (*)(evmc_vm*)> inner;
    size_t& room;
    bool nested;
    std::vector<boost::json::array> open = std::vector<boost::json::array>(1); // The calls inside each unfinished call.

    static evmc_result run(evmc_vm* vm, const evmc_host_interface* host, evmc_host_context* context,
                           evmc_revision rev, const evmc_message* message, const uint8_t* code, size_t size);
    static evmc_result call(evmc_host_context* context, const evmc_message* message);
    static bool selfdestruct(evmc_host_context* context, const evmc_address* account, const evmc_address* to);
    bool take(size_t bytes);

public:
    // About the bytes of text that the calls may still take. When it is not enough, `full` is set.
    Tracer(size_t& room, bool nested);
    Tracer(const Tracer&) = delete;

    bool full{};
    std::optional<evmc_status_code> status; // Of the outermost call, when it ran code.
    codec::Data output;
    // Adds the output or the error, and the calls inside, to the outermost call.
    void finish(boost::json::object& frame, bool success);
};
}
