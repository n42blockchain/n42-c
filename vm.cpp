#include "vm.hpp"
#include <evmc/evmc.hpp>
#include <evmone/baseline.hpp>
#include <evmone/evmone.h>
#include <evmone/vm.hpp>
#include <unordered_map>

namespace n42 {
namespace {
struct AnalyzingOnce : evmc_vm {
    evmc::VM inner{evmc_create_evmone()};
    std::unordered_map<evmc::bytes32, evmone::baseline::CodeAnalysis> seen; // By code hash.

    AnalyzingOnce() : evmc_vm{EVMC_ABI_VERSION, "evmone", "", [](evmc_vm* vm) { delete static_cast<AnalyzingOnce*>(vm); },
                              run, nullptr} {}

    static evmc_result run(evmc_vm* vm, const evmc_host_interface* host, evmc_host_context* context,
                           evmc_revision rev, const evmc_message* message, const uint8_t* code, size_t size) {
        auto& self = *static_cast<AnalyzingOnce*>(vm);
        auto* evmone = self.inner.get_raw_pointer();
        // Initcode has no account yet.
        if (message->kind == EVMC_CREATE || message->kind == EVMC_CREATE2)
            return evmone->execute(evmone, host, context, rev, message, code, size);
        const evmc::bytes32 hash = host->get_code_hash(context, &message->code_address);
        auto it = self.seen.find(hash);
        if (it == self.seen.end()) it = self.seen.emplace(hash, evmone::baseline::analyze({code, size})).first;
        // Calls inside may add entries, which keeps this one in place.
        return evmone::baseline::execute(static_cast<evmone::VM&>(*evmone), *host, context, rev, *message, it->second);
    }
};
}

evmc_vm* create_vm() { return new AnalyzingOnce; }
}
