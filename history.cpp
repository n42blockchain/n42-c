#include "history.hpp"
#include "parallel.hpp"
#include "voting.hpp"
#include <boost/endian/conversion.hpp>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <unistd.h>

namespace n42 {
using boost::endian::load_little_u64, boost::endian::store_little_u64;

static bool write_all(int fd, codec::Bytes bytes) {
    while (!bytes.empty()) {
        const auto n = write(fd, bytes.data(), bytes.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes = bytes.subspan(n);
    }
    return true;
}

History::History(const std::filesystem::path& path)
    : fd(open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC, 0600)) {
    if (fd < 0) throw std::runtime_error("Cannot create the history");
    writer = std::thread([this] {
        std::unique_lock lock(mutex);
        for (;;) {
            changed.wait(lock, [&] { return closing || !waiting.empty(); });
            if (waiting.empty()) return;
            auto [height, bytes] = std::move(waiting.front());
            waiting.pop_front();
            changed.notify_all();
            lock.unlock();
            const bool saved = write_all(fd, bytes) && !fdatasync(fd);
            node_log() << (saved ? "History height=" : "History failed height=") << height
                       << " accounts=" << (bytes.size() - 16) / row << '\n';
            lock.lock();
            if (!saved) {
                failed = true;
                changed.notify_all();
                return;
            }
        }
    });
}

History::~History() {
    {
        std::lock_guard lock(mutex);
        closing = true;
    }
    changed.notify_all();
    writer.join();
    close(fd);
}

void History::add(uint64_t height, const Accounts& before, const Accounts& after, unsigned threads) {
    std::vector<std::pair<const Address*, const Account*>> touched;
    touched.reserve(after.size());
    for (const auto& [address, account] : after) touched.emplace_back(&address, &account);
    constexpr size_t step = 256;
    std::vector<codec::Data> parts((touched.size() + step - 1) / step);
    in_parallel(touched.size(), step, before.can_share() ? threads : 1, [&](size_t from, size_t to) {
        auto& part = parts[from / step];
        for (size_t i = from; i < to; ++i) {
            const auto [address, now] = touched[i];
            const auto* old = before.peek(*address);
            const Entry was = old ? Entry{old->nonce, old->balance} : Entry{};
            if (was == Entry{now->nonce, now->balance}) continue;
            codec::append(part, *address);
            part.resize(part.size() + row - address->size());
            auto* at = part.data() + part.size() - row + address->size();
            store_little_u64(at, was.nonce);
            export_bits(was.balance, at + 8, 8, false);
        }
    });
    codec::Data bytes(16);
    for (const auto& part : parts) codec::append(bytes, part);
    store_little_u64(bytes.data(), height);
    store_little_u64(bytes.data() + 8, (bytes.size() - 16) / row);
    std::unique_lock lock(mutex);
    changed.wait(lock, [&] { return failed || waiting.size() < 8; }); // A slow disk holds up the blocks, not the memory.
    if (failed) return;
    if (last && height != last + 1) {
        node_log() << "History ends height=" << last << " next=" << height << '\n';
        failed = true;
        return;
    }
    last = height;
    waiting.emplace_back(height, std::move(bytes));
    changed.notify_all();
}

std::optional<History::Entry> History::before(const std::filesystem::path& path, const Address& address, uint64_t height) {
    std::ifstream file(path, std::ios::binary);
    std::array<unsigned char, row> bytes;
    auto read = [&](size_t size) { return bool(file.read(reinterpret_cast<char*>(bytes.data()), size)); };
    for (bool first = true; read(16); first = false) {
        const auto block = load_little_u64(bytes.data()), count = load_little_u64(bytes.data() + 8);
        if (first && height < block) throw std::out_of_range("before the history");
        const auto start = file.tellg();
        for (uint64_t low = 0, high = block < height ? 0 : count; low < high;) {
            const auto middle = low + (high - low) / 2;
            file.seekg(start + std::streamoff(middle * row));
            if (!read(row)) return {};
            Address found;
            std::copy_n(bytes.begin(), found.size(), found.begin());
            if (found == address) {
                Entry entry{load_little_u64(bytes.data() + 20), {}};
                import_bits(entry.balance, bytes.begin() + 28, bytes.end(), 8, false);
                return entry;
            }
            if (found < address) low = middle + 1;
            else high = middle;
        }
        file.seekg(start + std::streamoff(count * row));
    }
    return {};
}
}
