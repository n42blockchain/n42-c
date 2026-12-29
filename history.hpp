#pragma once
#include "accounts.hpp"
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <mutex>
#include <thread>

namespace n42 {
// Appends to a file what each account was before every block that changed it: for a block its height (u64) and its
// number of rows (u64), then the rows in the order of the addresses. A row is an address, the nonce (u64) and the
// balance (32 bytes). Zeros stand for an account that did not exist. All numbers are little endian.
class History {
public:
    static constexpr size_t row = 60;
    struct Entry {
        uint64_t nonce{};
        Fee balance{};
        bool operator==(const Entry&) const = default;
    };
    explicit History(const std::filesystem::path& path); // It must not exist yet.
    ~History();                                          // Writes what is left.
    // The first call says where the history begins. After a gap in the heights nothing more is added.
    void add(uint64_t height, const Accounts& before, const Accounts& after);
    uint64_t height() const { return last; } // Only the producer reads this.
    // What the account was before that block. Empty if no block from there on changed it. Throws std::out_of_range
    // for a block before the history begins.
    static std::optional<Entry> before(const std::filesystem::path& path, const Address& address, uint64_t height);

private:
    int fd;
    uint64_t last{};
    bool closing{}, failed{};
    std::mutex mutex;
    std::condition_variable changed;
    std::map<Address, Entry> current;
    std::deque<std::pair<uint64_t, std::shared_ptr<const std::map<Address, Account>>>> waiting;
    std::thread writer;
};
}
