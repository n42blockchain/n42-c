#include "trace.hpp"
#include <charconv>
#include "vm.hpp"
#include <algorithm>
#include <bit>
#include <boost/algorithm/hex.hpp>
#include <boost/endian/conversion.hpp>
#include <evmc/evmc.hpp>
#include <evmone/evmone.h>
#include <evmone/execution_state.hpp>
#include <evmone/instructions_opcodes.hpp>
#include <evmone/instructions_traits.hpp>
#include <evmone/tracing.hpp>
#include <evmone/vm.hpp>
#include <map>

namespace n42 {
using namespace codec;
namespace json = boost::json;

namespace {
// evmone calls back with its own context only, so the interface it gets finds the tracer here.
thread_local Tracer* tracer;
thread_local const evmc_host_interface* real;
thread_local evmc_host_context* asked; // What it is about.
thread_local evmc_host_interface watched;

json::string hex(Bytes bytes) {
    json::string out = "0x";
    out.reserve(2 + 2 * bytes.size());
    boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(out));
    return out;
}

json::string number(Bytes value) {
    auto text = hex(value);
    text.erase(2, std::min(text.find_first_not_of('0', 2), text.size() - 1) - 2);
    return text;
}

json::string number(int64_t value) {
    std::array<unsigned char, 8> bytes;
    boost::endian::store_big_s64(bytes.data(), value);
    return number(bytes);
}

}

const char* describe(evmc_status_code status) {
    switch (status) {
    case EVMC_REVERT: return "execution reverted";
    case EVMC_OUT_OF_GAS: return "out of gas";
    case EVMC_INVALID_INSTRUCTION:
    case EVMC_UNDEFINED_INSTRUCTION: return "invalid opcode";
    case EVMC_STACK_OVERFLOW: return "stack limit reached";
    case EVMC_STACK_UNDERFLOW: return "stack underflow";
    case EVMC_BAD_JUMP_DESTINATION: return "invalid jump destination";
    case EVMC_INVALID_MEMORY_ACCESS: return "return data out of bounds";
    case EVMC_STATIC_MODE_VIOLATION: return "write protection";
    default: return "execution failed";
    }
}

namespace {
// Logs of a failed call never happened, nor those of the calls inside.
void drop_logs(json::array& calls) {
    for (auto& call : calls) {
        call.get_object().erase("logs");
        if (auto* inner = call.get_object().if_contains("calls")) drop_logs(inner->get_array());
    }
}

void close(json::object& frame, std::optional<evmc_status_code> status, Bytes output, json::array calls, json::array logs) {
    if (!output.empty() && (status == EVMC_SUCCESS || status == EVMC_REVERT)) frame["output"] = hex(output);
    if (status != EVMC_SUCCESS) {
        frame["error"] = describe(status.value_or(EVMC_FAILURE));
        if (frame.at("type").get_string().starts_with("CREATE")) frame.erase("to");
        if (const auto reason = status == EVMC_REVERT ? revert_reason(output) : ""; !reason.empty()) frame["revertReason"] = reason;
    }
    if (status != EVMC_SUCCESS) drop_logs(calls);
    else if (!logs.empty()) frame["logs"] = std::move(logs);
    if (!calls.empty()) frame["calls"] = std::move(calls);
}
}

std::string revert_reason(Bytes output) {
    // Error(string): selector, offset 32, length, text.
    static const auto prefix = unhex("0x08c379a0" + std::string(62, '0') + "20" + std::string(56, '0'));
    std::string text;
    if (output.size() < 68 || !std::ranges::equal(prefix, output.first(prefix.size()))) return text;
    const auto size = boost::endian::load_big_u32(output.data() + 64);
    if (size <= output.size() - 68)
        for (auto c : output.subspan(68, std::min(size, 1024u))) text += c < 0x20 || c > 0x7e ? '?' : char(c);
    return text;
}

// Sees each instruction before it runs. What it cost is known when the next one of its call begins.
struct Tracer::Steps : evmone::Tracer {
    struct Open {
        size_t last{};             // Step.
        int64_t gas{}, inside{};   // Before it, and what the call that it made gave back, less what a creation got.
        std::optional<std::pair<evmc::bytes32, evmc::bytes32>> slot; // That it reads or writes.
        evmc::address account;
        int32_t depth{};
        bool any{};
        // The last instruction, for the end of code without one that stops.
        uint8_t op{};
        uint32_t pc{};
        const intx::uint256* bottom{};
        int height{};
        const evmone::ExecutionState* state{};
    };
    n42::Tracer& owner;
    json::array done;
    std::vector<Open> open;
    std::map<evmc::address, std::map<evmc::bytes32, evmc::bytes32>> storage; // Touched so far.
    explicit Steps(n42::Tracer& owner) : owner(owner) {}

    void settle(int64_t gas) {
        auto& call = open.back();
        if (!call.any || owner.full) return;
        auto& step = done[call.last].get_object();
        step["gasCost"] = call.gas - gas + call.inside;
        if (!call.slot) return;
        auto& seen = storage[call.account];
        seen[call.slot->first] = call.slot->second;
        if (!owner.take(200 * seen.size())) return;
        auto& shown = step["storage"].emplace_object();
        for (const auto& [key, value] : seen) shown[hex(key.bytes)] = hex(value.bytes);
    }

    void on_execution_start(evmc_revision, const evmc_message& message, evmc::bytes_view) noexcept override {
        open.push_back({.slot = {}, .account = message.recipient, .depth = message.depth + 1});
    }

    void on_instruction_start(uint32_t pc, const intx::uint256* top, int height, int64_t gas, const evmone::ExecutionState& state) noexcept override {
        settle(gas);
        auto& call = open.back();
        const auto& options = owner.options;
        if (!owner.take(200 + 100 * options.stack * height + 5 * options.memory * state.memory.size() + 2 * options.returned * state.return_data.size())) return;
        const auto op = pc < state.code.size() ? state.code[pc] : uint8_t(evmone::OP_STOP);
        const auto& traits = evmone::instr::traits[op];
        call.op = op;
        call.pc = pc;
        call.bottom = top - height;
        call.height = height;
        call.state = &state;
        const auto* name = op == evmone::OP_PREVRANDAO && state.rev < EVMC_PARIS ? "DIFFICULTY" : traits.since && *traits.since <= state.rev ? traits.name : nullptr;
        char digits[3]{};
        std::to_chars(digits, std::end(digits), op, 16);
        json::object step{{"pc", pc}, {"op", name ? json::string(name) : json::string("opcode 0x" + std::string(digits) + " not defined")},
                          {"gas", gas}, {"gasCost", 0}, {"depth", call.depth}};
        auto word = [&](int i) { return intx::be::store<evmc::bytes32>(top[-i]); };
        if (options.stack) {
            auto& stack = step["stack"].emplace_array();
            for (int i = height; i-- > 0;) stack.push_back(number(word(i).bytes));
        }
        if (options.memory && state.memory.size()) {
            auto& memory = step["memory"].emplace_array();
            for (size_t at = 0; at < state.memory.size(); at += 32) memory.push_back(hex({&const_cast<evmone::ExecutionState&>(state).memory[at], 32}));
        }
        if (options.returned && !state.return_data.empty()) step["returnData"] = hex({state.return_data.data(), state.return_data.size()});
        call.last = done.size();
        call.gas = gas;
        call.inside = 0;
        call.any = true;
        call.slot.reset();
        if (options.storage && op == evmone::OP_SLOAD && height > 0) {
            const auto key = word(0);
            call.slot.emplace(key, real->get_storage(asked, &call.account, &key));
        }
        if (options.storage && op == evmone::OP_SSTORE && height > 1) call.slot.emplace(word(0), word(1));
        done.push_back(std::move(step));
    }

    void on_execution_end(const evmc_result& result) noexcept override {
        const auto& last = open.back();
        // evmone does not tell of the STOP behind the code.
        if (result.status_code == EVMC_SUCCESS && last.any && last.op != evmone::OP_STOP && last.op != evmone::OP_RETURN && last.op != evmone::OP_SELFDESTRUCT) {
            const auto& traits = evmone::instr::traits[last.op];
            const auto height = last.height + traits.stack_height_change;
            on_instruction_start(last.pc + 1 + traits.immediate_size, last.bottom + height, height, result.gas_left, *last.state);
        }
        auto& call = open.back();
        if (result.status_code == EVMC_SUCCESS || result.status_code == EVMC_REVERT) settle(result.gas_left);
        else if (call.any && !owner.full) done[call.last].get_object()["error"] = describe(result.status_code);
        open.pop_back();
    }
};

Tracer::Tracer(size_t& room, const TraceOptions& options, size_t first_log)
    : evmc_vm{EVMC_ABI_VERSION, "tracer", "", [](evmc_vm*) {}, run, nullptr},
      inner(options.calls ? create_vm() : evmc_create_evmone(), [](evmc_vm* vm) { vm->destroy(vm); }), room(room), options(options), next_log(first_log) {
    if (options.calls) return;
    auto all = std::make_unique<Steps>(*this);
    steps = all.get();
    static_cast<evmone::VM*>(inner.get())->add_tracer(std::move(all));
}

json::array Tracer::instructions() { return std::move(steps->done); }

void Tracer::keep_log(const evmc_address& account, Bytes data, std::span<const evmc_bytes32> topics) {
    if (!options.logs) return;
    const auto index = next_log++;
    if ((!options.nested && open.size() > 1) || !take(300 + 2 * data.size())) return;
    json::array names;
    for (const auto& topic : topics) names.push_back(hex(topic.bytes));
    open.back().logs.push_back(json::object{{"address", hex(account.bytes)}, {"topics", std::move(names)}, {"data", hex(data)},
                                            {"index", number(int64_t(index))}, {"position", number(int64_t(open.back().calls.size()))}});
}

void Tracer::moved(evmc_revision rev, const evmc_address& from, const evmc_address& to, const evmc_uint256be& value) {
    revision = rev;
    if (rev < EVMC_AMSTERDAM || evmc::is_zero(value) || std::ranges::equal(from.bytes, to.bytes)) return;
    using namespace evmc::literals;
    std::array<evmc_bytes32, 3> topics{0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef_bytes32};
    std::ranges::copy(from.bytes, topics[1].bytes + 12);
    std::ranges::copy(to.bytes, topics[2].bytes + 12);
    keep_log(0xfffffffffffffffffffffffffffffffffffffffe_address, value.bytes, topics);
}

void Tracer::log(evmc_host_context* context, const evmc_address* account, const uint8_t* data, size_t size, const evmc_bytes32 topics[], size_t count) {
    tracer->keep_log(*account, {data, size}, {topics, count});
    real->emit_log(context, account, data, size, topics, count);
}

bool Tracer::take(size_t bytes) {
    if (full || bytes > room) full = true;
    else room -= bytes;
    return !full;
}

evmc_result Tracer::run(evmc_vm* vm, const evmc_host_interface* host, evmc_host_context* context,
                        evmc_revision rev, const evmc_message* message, const uint8_t* code, size_t size) {
    auto& self = *static_cast<Tracer*>(vm);
    if (!message->depth) {
        tracer = &self;
        real = host;
        asked = context;
        watched = *host;
        if (self.options.nested || self.options.logs || self.steps) watched.call = call, watched.selfdestruct = selfdestruct;
        if (self.options.logs) watched.emit_log = log;
    }
    auto result = self.inner->execute(self.inner.get(), &watched, context, rev, message, code, size);
    if (message->depth) return result;
    self.status = result.status_code;
    if (self.take(2 * result.output_size)) self.output.assign(result.output_data, result.output_data + result.output_size);
    return result;
}

evmc_result Tracer::call(evmc_host_context* context, const evmc_message* message) {
    auto& self = *tracer;
    const bool shown = self.options.calls && self.options.nested;
    if (self.full || (shown && !self.take(500 + 2 * message->input_size))) return real->call(context, message);
    const bool create = message->kind == EVMC_CREATE || message->kind == EVMC_CREATE2;
    const bool own = message->kind == EVMC_DELEGATECALL || message->kind == EVMC_CALLCODE;
    const auto* type = message->kind == EVMC_CREATE ? "CREATE" : message->kind == EVMC_CREATE2 ? "CREATE2" :
        message->kind == EVMC_DELEGATECALL ? "DELEGATECALL" : message->kind == EVMC_CALLCODE ? "CALLCODE" :
        message->flags & EVMC_STATIC ? "STATICCALL" : "CALL";
    const auto address = [](const evmc_address& a) { return hex(a.bytes); };
    json::object frame{{"type", type}, {"from", address(own ? message->recipient : message->sender)},
                       {"to", address(own ? message->code_address : message->recipient)},
                       {"gas", number(message->gas + message->state_gas)}, {"input", hex({message->input_data, message->input_size})}};
    if (frame.at("type") != "STATICCALL") frame["value"] = number(message->value.bytes);
    const auto first_log = self.next_log;
    self.open.emplace_back();
    if (create || message->kind == EVMC_CALL) self.moved(self.revision, message->sender, message->recipient, message->value);
    auto result = real->call(context, message);
    auto inside = std::move(self.open.back());
    self.open.pop_back();
    if (result.status_code != EVMC_SUCCESS) self.next_log = first_log;
    // The price of a creation does not count the gas that goes with it, that of a call does.
    if (self.steps) self.steps->open.back().inside = result.gas_left - (create ? message->gas : 0);
    if (!shown) return result;
    frame["gasUsed"] = number(message->gas + message->state_gas - result.gas_left - result.state_gas.left);
    Data code; // A creation gives back no output.
    if (create && result.status_code == EVMC_SUCCESS) {
        code.resize(real->get_code_size(context, &message->recipient));
        real->copy_code(context, &message->recipient, 0, code.data(), code.size());
    }
    const auto output = code.empty() ? Bytes(result.output_data, result.output_size) : Bytes(code);
    if (self.take(2 * output.size())) {
        close(frame, result.status_code, output, std::move(inside.calls), std::move(inside.logs));
        self.open.back().calls.push_back(std::move(frame));
    }
    return result;
}

bool Tracer::selfdestruct(evmc_host_context* context, const evmc_address* account, const evmc_address* to) {
    if (tracer->options.calls && tracer->options.nested && tracer->take(300))
        tracer->open.back().calls.push_back(json::object{{"type", "SELFDESTRUCT"}, {"from", hex(account->bytes)}, {"to", hex(to->bytes)},
            {"gas", "0x0"}, {"gasUsed", "0x0"}, {"input", "0x"}, {"value", number(real->get_balance(context, account).bytes)}});
    tracer->moved(tracer->revision, *account, *to, real->get_balance(context, account));
    return real->selfdestruct(context, account, to);
}

void Tracer::finish(json::object& frame, bool success) {
    if (success) status = EVMC_SUCCESS;
    else if (status == EVMC_SUCCESS) status = EVMC_FAILURE; // The code of a creation could not be paid for.
    close(frame, status, output, std::move(open.front().calls), std::move(open.front().logs));
}
}
