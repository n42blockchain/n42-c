#include "trace.hpp"
#include "vm.hpp"
#include <algorithm>
#include <bit>
#include <boost/algorithm/hex.hpp>
#include <boost/endian/conversion.hpp>
#include <evmc/evmc.hpp>

namespace n42 {
using namespace codec;
namespace json = boost::json;

namespace {
// evmone calls back with its own context only, so the interface it gets finds the tracer here.
thread_local Tracer* tracer;
thread_local const evmc_host_interface* real;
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

void close(json::object& frame, std::optional<evmc_status_code> status, Bytes output, json::array calls) {
    if (status == EVMC_SUCCESS || (status == EVMC_REVERT && !output.empty())) frame["output"] = hex(output);
    if (status != EVMC_SUCCESS) {
        frame["error"] = describe(status.value_or(EVMC_FAILURE));
        if (frame.at("type").get_string().starts_with("CREATE")) frame.erase("to");
        if (const auto reason = status == EVMC_REVERT ? revert_reason(output) : ""; !reason.empty()) frame["revertReason"] = reason;
    }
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

Tracer::Tracer(size_t& room, bool nested)
    : evmc_vm{EVMC_ABI_VERSION, "tracer", "", [](evmc_vm*) {}, run, nullptr},
      inner(create_vm(), [](evmc_vm* vm) { vm->destroy(vm); }), room(room), nested(nested) {}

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
        watched = *host;
        if (self.nested) watched.call = call, watched.selfdestruct = selfdestruct;
    }
    auto result = self.inner->execute(self.inner.get(), &watched, context, rev, message, code, size);
    if (message->depth) return result;
    self.status = result.status_code;
    if (self.take(2 * result.output_size)) self.output.assign(result.output_data, result.output_data + result.output_size);
    return result;
}

evmc_result Tracer::call(evmc_host_context* context, const evmc_message* message) {
    auto& self = *tracer;
    if (!self.take(500 + 2 * message->input_size)) return real->call(context, message);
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
    self.open.emplace_back();
    auto result = real->call(context, message);
    auto calls = std::move(self.open.back());
    self.open.pop_back();
    frame["gasUsed"] = number(message->gas + message->state_gas - result.gas_left - result.state_gas.left);
    Data code; // A creation gives back no output.
    if (create && result.status_code == EVMC_SUCCESS) {
        code.resize(real->get_code_size(context, &message->recipient));
        real->copy_code(context, &message->recipient, 0, code.data(), code.size());
    }
    const auto output = code.empty() ? Bytes(result.output_data, result.output_size) : Bytes(code);
    if (self.take(2 * output.size())) {
        close(frame, result.status_code, output, std::move(calls));
        self.open.back().push_back(std::move(frame));
    }
    return result;
}

bool Tracer::selfdestruct(evmc_host_context* context, const evmc_address* account, const evmc_address* to) {
    if (tracer->take(300))
        tracer->open.back().push_back(json::object{{"type", "SELFDESTRUCT"}, {"from", hex(account->bytes)}, {"to", hex(to->bytes)},
            {"gas", "0x0"}, {"gasUsed", "0x0"}, {"input", "0x"}, {"value", number(real->get_balance(context, account).bytes)}});
    return real->selfdestruct(context, account, to);
}

void Tracer::finish(json::object& frame, bool success) {
    if (success) status = EVMC_SUCCESS;
    else if (status == EVMC_SUCCESS) status = EVMC_FAILURE; // The code of a creation could not be paid for.
    close(frame, status, output, std::move(open.front()));
}
}
