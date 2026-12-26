#pragma once
#include "transfer.hpp"

namespace n42 {
std::optional<Receipt> execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, codec::Bytes raw,
                                        std::string* reason = nullptr);
}
