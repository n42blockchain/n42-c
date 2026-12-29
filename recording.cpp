#include "voting.hpp"
#include "gas.hpp"
#include "genesis.hpp"
#include "allocation.hpp"
#include "block_zero.hpp"
#include "execution.hpp"
#include "recording.hpp"
#include "peer.hpp"
#include "seal.hpp"
#include "trie.hpp"
#include "transaction.hpp"
#include <algorithm>
#include <charconv>
#include <future>
#include <sstream>
#include <thread>

namespace n42 {
using namespace codec;

static uint64_t integer(std::string_view text) {
    uint64_t value;
    auto end = text.data() + text.size();
    auto result = std::from_chars(text.data(), end, value, 16);
    if (result.ec != std::errc{} || result.ptr != end) throw std::invalid_argument("invalid hex integer");
    return value;
}

static Address address(std::string_view text) {
    auto bytes = unhex(text);
    Address out;
    if (bytes.size() != out.size()) throw std::invalid_argument("address length");
    std::ranges::copy(bytes, out.begin());
    return out;
}

// Both recordings contain only types 2 and 4, with empty access lists.
static Data recorded_tx(std::istringstream& row) {
    std::string hash, type, chain, nonce, tip, fee, gas, to, value, input, access, auth, v, r, s;
    if (!(row >> hash >> type >> chain >> nonce >> tip >> fee >> gas >> to >> value >>
          input >> access >> auth >> v >> r >> s) || access != "-" ||
        (type != "2" && type != "4") || (type == "2" && auth != "-") || auth.ends_with(','))
        throw std::invalid_argument("unexpected transaction row");
    auto number = [](std::string x) {
        if (x.empty()) throw std::invalid_argument("missing numeric field");
        if (x == "0") return rlp(0);
        return rlp(unhex((x.size() % 2 ? "0x0" : "0x") + x));
    };
    auto bytes = [](const std::string& x) { return rlp(x == "-" ? Data{} : unhex("0x" + x)); };
    Data fields;
    for (auto& x : {chain, nonce, tip, fee, gas}) append(fields, number(x));
    append(fields, bytes(to)); append(fields, number(value)); append(fields, bytes(input));
    append(fields, list({}));
    if (type == "4") {
        Data entries;
        std::istringstream items(auth);
        for (std::string item; std::getline(items, item, ',');) {
            if (std::ranges::count(item, ':') != 5 || item.ends_with(':'))
                throw std::invalid_argument("invalid authorization");
            Data entry;
            std::istringstream parts(item);
            unsigned i = 0;
            for (std::string x; std::getline(parts, x, ':');)
                append(entry, i++ == 1 ? bytes(x) : number(x));
            append(entries, list(entry));
        }
        append(fields, list(entries));
    }
    for (auto& x : {v, r, s}) append(fields, number(x));
    Data raw{static_cast<unsigned char>(type.front() - '0')};
    append(raw, list(fields));
    if (!std::ranges::equal(keccak(raw), unhex("0x" + hash)))
        throw std::invalid_argument("transaction hash mismatch");
    return raw;
}

// The recorded RPC rows omit fields fixed by Profile 1.
static Header recorded_header(std::istringstream& row) {
    std::string hash, parent, maker, state, txs, receipts, bloom, number, limit, used, time,
                extra, fee, rewards, evidence, requests, registry;
    if (!(row >> hash >> parent >> maker >> state >> txs >> receipts >> bloom >> number >>
          limit >> used >> time >> extra >> fee >> rewards >> evidence >> requests >> registry))
        throw std::invalid_argument("short block row");
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    auto bytes = [&](const std::string& s) { field(unhex("0x" + s)); };
    auto numeric = [&](const std::string& s) { field(integer(s)); };
    bytes(parent); field(Hash{}); bytes(maker); bytes(state);
    bytes(txs); bytes(receipts); bytes(bloom); field(0);
    numeric(number); numeric(limit); numeric(used); numeric(time); bytes(extra);
    field(Hash{}); field(Data(8)); numeric(fee); bytes(rewards); field(0); field(0);
    bytes(evidence); bytes(requests); field(0); numeric(number); bytes(registry);
    auto h = decode_header(list(fields));
    if (!h || !std::ranges::equal(h->hash, unhex("0x" + hash)))
        throw std::invalid_argument("block hash mismatch at " + number);
    return *h;
}

// Only independent checks run here. The caller keeps transactions in block order.
static bool check_batch(std::span<const Bytes> batch, const auto& check) {
    if (batch.size() < 8) return std::ranges::all_of(batch, check);
    const auto count = std::clamp(std::thread::hardware_concurrency(), 1u, 8u);
    auto run = [&](size_t start) {
        for (size_t i = start; i < batch.size(); i += count)
            if (!check(batch[i])) return false;
        return true;
    };
    std::vector<std::future<bool>> jobs;
    for (unsigned i = 1; i < count; ++i) jobs.push_back(std::async(run, i));
    bool valid = run(0);
    for (auto& job : jobs) valid &= job.get();
    return valid;
}

static std::optional<RecordingStats> verify_blocks(const boost::json::object& genesis, std::istream* input,
                                                Bytes expected_head, const BlockVisitor& visit, uint64_t headers_only,
                                                std::istream* history, uint64_t* failed_row,
                                                std::optional<uint64_t>* unexpected_height,
                                                std::span<const int> ranges, uint64_t count, PeerSocket* yamux, uint64_t available,
                                                std::vector<Data>* headers = nullptr, std::span<const Bytes> local = {},
                                                uint64_t anchor = 0, const Hash* saved = nullptr, const Header* trusted_zero = nullptr,
                                                const OlderAncestor& older = {}, SharedWork* shared = nullptr, unsigned frame_threads = 0) try {
    if (unexpected_height) unexpected_height->reset();
    if (failed_row) *failed_row = 0;
    if (expected_head.size() != 32) return {};
    std::vector<Header> chain;
    if (trusted_zero) chain.push_back(*trusted_zero);
    else {
        auto zero = block_zero(genesis);
        if (!zero) return {};
        chain.push_back(decode_header(*zero).value());
    }
    RecordingStats stats;
    const auto& config = genesis.at("config");
    const auto& hs = config.at("hotstuff");
    const auto& params = hs.at("committeePool");
    CommitteePool pool{{}, params.at("poolSize").to_number<uint64_t>(),
                       params.at("committeeSize").to_number<uint64_t>(), params.at("rampBlocks").to_number<uint64_t>()};
    auto seed = unhex(params.at("seedHex").as_string());
    if (seed.size() != pool.seed.size()) return {};
    std::ranges::copy(seed, pool.seed.begin());
    auto tenure = hs.at("leaderTenure").to_number<uint64_t>();
    auto interval = hs.at("blockIntervalMs").to_number<uint64_t>();
    auto faucet = address(hs.at("devFaucetAddress").as_string());
    auto reward = quantity(hs.at("devBlockReward"));
    std::vector<Address> members;
    std::vector<Data> keys;
    for (auto& v : hs.at("validators").as_array()) {
        members.push_back(address(v.at("address").as_string()));
        keys.push_back(unhex(v.at("blsKey").as_string()));
    }
    const auto chain_id = config.at("chainId").to_number<uint64_t>();
    if (frame_threads && chain_id != 1220) return {};
    const auto falcon = falcon_from(config.as_object());
    const auto forks = fork_times(config.as_object());
    std::vector<Reward> paid;
    std::vector<Data> raw;
    uint64_t falcons = 0; // In the current body.
    bool checked = false;
    auto root_of_body = [&] { return frame_threads ? frame_root(raw, frame_threads) : transaction_root(raw); };
    Hash shared_root; // Of the transactions in raw, with shared work.
    auto body_ok = [&](const Header* child) {
        const auto& h = chain.back();
        if (h.number && h.number <= headers_only) return child && (!visit || visit(h, child, {}, {}));
        if (checked) return visit(h, child, {}, {});
        return !h.number || (check_rewards(h, block_rewards(h.maker, faucet, reward), paid) &&
                             (shared ? shared_root : root_of_body()) == h.tx_root && (!visit || visit(h, child, raw, paid)));
    };
    auto accept_header = [&](Header h) {
        const auto& parent = chain.back();
        // Only a verified certificate is worth the search.
        auto signed_older = [&](const Certificate& qc) {
            return saved && older && verify_commit_qc(h, keys, chain_id, chain.front().hash) && older(qc);
        };
        const bool empty = parent.number && (parent.number <= headers_only
            ? parent.tx_root == transaction_root({}) : raw.empty());
        if (unexpected_height && history && stats.blocks < headers_only && h.number != stats.blocks + 1)
            *unexpected_height = h.number;
        if (h.time < forks.osaka) {
            node_log() << "Refused block at height " << h.number << ", its time is before osakaTime " << forks.osaka << '\n';
            return false;
        }
        if (saved && !stats.blocks) {
            if (h.hash != *saved) return false;
        } else if ((!trusted_zero && empty && h.receipts_root != receipts_root({})) ||
                   !links(h, parent, chain.front().time, interval) ||
                   !check_evidence(h, parent, pool) ||
                   !check_committee(h, members, tenure, chain, signed_older)) return false;
        auto proposer = leader(keys.size(), tenure, h.view);
        if (!proposer || h.maker != members[*proposer] || !verify_seal(h, keys[*proposer])) return false;
        if (h.qc) {
            if (!verify_commit_qc(h, keys, chain_id, chain.front().hash))
                return false;
            ++stats.certificates;
        }
        if (!body_ok(&h)) return false;
        raw.clear();
        falcons = 0;
        paid.clear();
        checked = false;
        chain.push_back(std::move(h));
        ++stats.blocks;
        return true;
    };
    auto kinds = [&] { return TransactionRules{.newest = chain.back().number >= falcon ? 5 : 4}; };
    auto check_tx = [&](Bytes bytes) {
        auto tx = decode_transaction(bytes, chain_id, chain.back().limit, false, nullptr, kinds());
        auto sender = tx ? recover_sender(*tx) : std::nullopt;
        return sender && check_gas(*tx, *sender, chain.back().fee, chain.back().time < forks.amsterdam);
    };
    auto accept_tx = [&](Data bytes, std::vector<Bytes>* batch = nullptr) {
        raw.push_back(std::move(bytes));
        ++stats.transactions;
        if (!raw.back().empty() && raw.back().front() == 5) {
            if (++falcons > chain.back().limit / falcon_share) return false;
            if (batch) {
                batch->push_back(raw.back());
                return true;
            }
        }
        return check_tx(raw.back());
    };
    auto accept_body = [&](Bytes encoded) {
        const auto block = encoded;
        auto fields = take(encoded, true).value();
        if (!encoded.empty()) return false;
        auto header = take(fields, true).value();
        if (shared && shared->header_vote) {
            if (chain_id != 1220 || !shared->unexecuted || !fields.empty() ||
                !accept_header(decode_header(list(header)).value())) return false;
            const auto& h = chain.back();
            if (h.rewards_root != rewards_root(block_rewards(h.maker, faucet, reward))) return false;
            checked = true;
            return true;
        }
        auto txs = take(fields, true).value();
        auto verifiers = take(fields, true).value();
        auto rewards = take(fields, true).value();
        auto encoded_header = list(header);
        if (!fields.empty() || !verifiers.empty() || !accept_header(decode_header(encoded_header).value())) return false;
        if (headers) {
            // Fetch the old tip again with its body. Its header confirmed the saved VM.
            if (stats.blocks > headers->size()) headers->push_back(std::move(encoded_header));
            else if (headers->back() != encoded_header) return false;
        }
        if (shared && shared->checked(block)) {
            checked = true;
            return true;
        }
        std::vector<Bytes> batch;
        std::vector<Bytes> parts;
        auto part = txs;
        size_t tx_count = 0;
        while (!txs.empty()) {
            auto tx = take(txs).value();
            if (++tx_count > chain.back().limit / minimum_tx_gas) return false;
            if (shared) {
                if (!frame_threads || !shared->unexecuted) raw.emplace_back(tx.begin(), tx.end());
                falcons += !tx.empty() && tx.front() == 5;
                if (frame_threads && (tx_count % frame_size == 0 || txs.empty())) {
                    parts.push_back(part.first(part.size() - txs.size()));
                    part = txs;
                }
            } else if (!accept_tx(Data(tx.begin(), tx.end()), &batch)) return false;
        }
        if (shared) {
            if (falcons > chain.back().limit / falcon_share) return false;
            shared->senders.clear();
            auto root = std::async(std::launch::async, [&] {
                return frame_threads ? encoded_frame_root(parts, frame_threads) : transaction_root(raw);
            });
            if (!shared->unexecuted) for (auto& known : recover_all(raw, chain_id, chain.back().limit, shared->threads, kinds())) {
                if (!known || !check_gas(known->tx, known->sender, chain.back().fee, chain.back().time < forks.amsterdam)) return false;
                shared->senders.push_back(std::move(*known));
            }
            stats.transactions += tx_count;
            shared_root = root.get();
        }
        if (!check_batch(batch, check_tx)) return false;
        while (!rewards.empty()) {
            auto entry = take(rewards, true).value();
            auto recipient = take(entry).value();
            auto amount = take(entry).value();
            if (paid.size() >= 2 || !entry.empty() || recipient.size() != 20 || amount.size() > 32 ||
                (!amount.empty() && !amount.front())) return false;
            Reward item{};
            std::ranges::copy(recipient, item.address.begin());
            for (auto byte : amount) item.wei = (item.wei << 8) | byte;
            paid.push_back(item);
        }
        return true;
    };
    for (const auto& block : local)
        if (!accept_body(block)) return {};
    if (headers && !headers->empty()) {
        if (headers->size() < 2 || headers->size() > count || headers->size() > available) return {};
        headers_only = headers->size() - 1;
        for (size_t i = 0; i < headers_only; ++i)
            if (!accept_header(decode_header((*headers)[i]).value())) return {};
    }
    // Status used stream 1. Check identify before opening any range stream.
    if (yamux && !PeerStream(*yamux, 3).identify()) return {};
    for (uint64_t id = 5; stats.blocks < count; id += 2) {
        if (id > UINT32_MAX || (!yamux && ranges.empty())) return {};
        if (stats.blocks == available) {
            if (!yamux) return {};
            auto next = PeerStream(*yamux, id).status();
            if (!next || *next <= available) return {};
            available = *next;
            continue;
        }
        PeerSocket direct(yamux ? -1 : ranges.front());
        PeerStream stream(yamux ? *yamux : direct, yamux ? id : 0);
        if (!yamux) ranges = ranges.subspan(1);
        auto start = stats.blocks + 1;
        auto length = std::min<uint64_t>(std::min(count, available) - stats.blocks, 1024);
        if (!stream.request_range(start, length)) return {};
        for (uint64_t i = 0; i < length; ++i) {
            // Only a clean EOF between complete bodies permits continuation.
            if (i && stream.finished()) break;
            auto block = stream.read_body(chain.front().hash);
            if (!accept_body(block)) return {};
        }
        if (!stream.finished()) return {};
    }
    if (!input && stats.blocks != count) return {};
    for (std::string line; input && std::getline(history && stats.blocks < headers_only ? *history : *input, line);) {
        if (failed_row && history && stats.blocks < headers_only) *failed_row = stats.blocks + 1;
        std::istringstream row(line);
        std::string tag;
        row >> tag;
        if (tag == "block") {
            if (!accept_header(recorded_header(row))) return {};
        } else if (stats.blocks <= headers_only) return {};
        else if (tag == "reward") {
            std::string recipient, amount;
            if (!(row >> recipient >> amount)) return {};
            paid.push_back({address("0x" + recipient), Fee(integer(amount)) * 1'000'000'000});
        } else if (tag == "tx") {
            if (!accept_tx(recorded_tx(row))) return {};
        } else return {};
        if (row >> tag) return {};
        if (failed_row) *failed_row = 0;
    }
    if ((input && (input->bad() || !input->eof())) || !stats.blocks) return {};
    if (anchor) {
        if (anchor >= stats.blocks) return {};
        const auto& qc = chain.back().qc;
        const auto& parent = chain[stats.blocks - 1];
        if (!qc || qc->block != parent.hash || qc->view < parent.view) return {};
    }
    if (!std::ranges::equal(chain[anchor ? anchor : stats.blocks].hash, expected_head) || !body_ok(nullptr)) return {};
    return stats;
} catch (const std::exception&) {
    return {};
}

bool verify_local_chain(const boost::json::object& genesis, const Header& zero, std::span<const Data> blocks,
                        const Hash& head, const BlockVisitor& visit, const Hash* saved, const OlderAncestor& older,
                        SharedWork* shared, unsigned frame_threads) {
    std::vector<Bytes> views;
    for (const auto& block : blocks) views.emplace_back(block);
    return verify_local_chain(genesis, zero, views, head, visit, saved, older, shared, frame_threads);
}

bool verify_local_chain(const boost::json::object& genesis, const Header& zero, std::span<const Bytes> blocks,
                        const Hash& head, const BlockVisitor& visit, const Hash* saved, const OlderAncestor& older,
                        SharedWork* shared, unsigned frame_threads) {
    return visit && verify_blocks(genesis, nullptr, head, visit, 0, nullptr, nullptr, nullptr,
                                  {}, blocks.size(), nullptr, 0, nullptr, blocks, 0, saved, &zero, older, shared, frame_threads).has_value();
}

std::optional<RecordingStats> verify_recording(const boost::json::object& genesis, std::istream& input,
                                                Bytes expected_head, const BlockVisitor& visit, uint64_t headers_only,
                                                std::istream* history, uint64_t* failed_row,
                                                std::optional<uint64_t>* unexpected_height, unsigned frame_threads) {
    return verify_blocks(genesis, &input, expected_head, visit, headers_only, history, failed_row,
                         unexpected_height, {}, 0, nullptr, 0, nullptr, {}, 0, nullptr, nullptr, {}, nullptr, frame_threads);
}

std::optional<RecordingStats> verify_range(const boost::json::object& genesis, std::span<const int> ranges, uint64_t count,
                                           Bytes expected_head, const BlockVisitor& visit, PeerSocket* yamux, uint64_t available,
                                           std::vector<Data>* headers, uint64_t anchor) {
    if ((!yamux && ranges.empty()) || !visit) return {};
    return verify_blocks(genesis, nullptr, expected_head, visit, 0, nullptr, nullptr, nullptr, ranges, count, yamux, available, headers, {}, anchor);
}
}
