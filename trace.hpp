#pragma once
#include "accounts.hpp"
#include <boost/json.hpp>
#include <evmc/evmc.h>
#include <memory>

namespace n42 {
// The text of Error(string), with only plain characters, or nothing.
std::string revert_reason(codec::Bytes output);
const char* describe(evmc_status_code status); // Why a call failed.

struct TraceOptions {
    bool calls = true; // The frames of geth's callTracer, not each instruction.
    bool nested = true, logs = false;                                   // Of the frames.
    bool stack = true, storage = true, memory = false, returned = false; // Of the instructions.
};

// Runs one transaction with evmone and keeps each call or each instruction in it, as geth writes them.
class Tracer : public evmc_vm {
    std::unique_ptr<evmc_vm, void (*)(evmc_vm*)> inner;
    size_t& room;
    const TraceOptions options;
    struct Frame {
        boost::json::array calls, logs;
    };
    std::vector<Frame> open = std::vector<Frame>(1); // What is inside each unfinished call.
    size_t next_log;
    evmc_revision revision{};
    struct Steps;
    Steps* steps{}; // Belongs to the VM.

    static evmc_result run(evmc_vm* vm, const evmc_host_interface* host, evmc_host_context* context,
                           evmc_revision rev, const evmc_message* message, const uint8_t* code, size_t size);
    static evmc_result call(evmc_host_context* context, const evmc_message* message);
    static bool selfdestruct(evmc_host_context* context, const evmc_address* account, const evmc_address* to);
    static void log(evmc_host_context* context, const evmc_address* account, const uint8_t* data, size_t size,
                    const evmc_bytes32 topics[], size_t count);
    bool take(size_t bytes);
    void keep_log(const evmc_address& account, codec::Bytes data, std::span<const evmc_bytes32> topics);

public:
    // About the bytes of text that the calls may still take. When it is not enough, `full` is set.
    // The first log of the transaction has that number in its block.
    explicit Tracer(size_t& room, const TraceOptions& options = {}, size_t first_log = 0);
    Tracer(const Tracer&) = delete;

    // The log of ether that moves with a call since Amsterdam (EIP-7708). For the outermost call, before it runs.
    void moved(evmc_revision rev, const evmc_address& from, const evmc_address& to, const evmc_uint256be& value);

    bool full{};
    std::optional<evmc_status_code> status; // Of the outermost call, when it ran code.
    codec::Data output;
    // Adds the output or the error, and the calls inside, to the outermost call.
    void finish(boost::json::object& frame, bool success);
    boost::json::array instructions();
};
}
