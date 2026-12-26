#pragma once
#include <evmc/evmc.h>

namespace n42 {
// evmone that analyzes each contract once in its lifetime. By itself it does so in every call, which costs far more
// time than a warm call of a large contract pays for. Use one per transaction, whose gas bounds what it keeps.
evmc_vm* create_vm();
}
