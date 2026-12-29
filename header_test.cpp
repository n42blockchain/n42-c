#include "header.hpp"
#include "codec.hpp"
#include <algorithm>
#include <boost/algorithm/hex.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>

using namespace n42;
// Use genesis so a malformed field cannot be rejected just because it changes the seal.
static bool rejects_bad_fields(codec::Bytes encoded) {
    auto payload = codec::take(encoded, true).value();
    std::array<codec::Bytes, 24> fields;
    for (auto& field : fields) field = codec::take(payload).value();
    auto rejected = [&](size_t index, codec::Bytes replacement) {
        codec::Data body;
        for (size_t j = 0; j < fields.size(); ++j)
            codec::append(body, codec::rlp(index == j ? replacement : fields[j]));
        return !decode_header(codec::list(body));
    };
    for (size_t i = 0; i < fields.size(); ++i) {
        codec::Data bad(fields[i].begin(), fields[i].end());
        if (i == 12) bad.resize(4097);
        else if ((i >= 8 && i <= 11) || i == 15 || i == 22) bad.insert(bad.begin(), 0);
        else if (bad.empty()) bad.push_back(1);
        else bad.pop_back();
        if (!rejected(i, bad)) return std::cerr << "Accepted header field " << i << '\n', false;
    }
    return rejected(22, codec::Data{1}); // Canonical integer, different from the block number.
}

int main(int argc, char** argv) {
    if (argc != 3) return 1;
    CommitteePool standard{{}, 200000, 512, 1000000};
    standard.seed.fill(1);
    CommitteePool small{standard.seed, 64, 8, 100};
    std::ifstream cases(argv[2]);
    Header parent{}, child{};
    unsigned count = 0;
    uint64_t active;
    for (std::string kind, hash, receipts, bytes, root;
         cases >> kind >> parent.number >> hash >> receipts >> active >> bytes >> root;) {
        auto pool = kind == "standard" ? standard : small;
        if (hash.size() != 64 || receipts.size() != 64 || root.size() != 64) return 1;
        boost::algorithm::unhex(hash, parent.hash.begin());
        boost::algorithm::unhex(receipts, parent.receipts_root.begin());
        boost::algorithm::unhex(root, child.evidence_root.begin());
        if (!check_evidence(child, parent, pool)) return 1;
        parent.receipts_root[0] ^= 1;
        if (check_evidence(child, parent, pool)) return 1;
        ++count;
    }
    if (count != 11 || check_evidence(child, parent, {small.seed, 65536, 65536, 0}) ||
        check_evidence(child, parent, {small.seed, 7, 8, 0}) ||
        check_evidence(child, parent, {small.seed, 1, 0, 0}) ||
        check_evidence(child, parent, {small.seed, UINT64_MAX, 1, 2})) return 1;
    std::ifstream file(argv[1]);
    // Validator order from genesis/unbound.json.
    std::vector<Address> validators;
    for (std::string address : {"0af682426022f37276f3576c7560158a4070d8b2",
                                "77ff2e5d6dc13abe5c5a1cce449f8afe700b5d59",
                                "d10ba39a54d488a12ee10204ad075b924a0d4393",
                                "94a62e128fb8499d75ed367f8c92e18dbd8f3fa4"}) {
        boost::algorithm::unhex(address, validators.emplace_back().begin());
    }
    // AM38: a leader may re-propose its own earlier block, including after a full rotation.
    Header proposed{};
    Certificate justify{2, proposed.parent, 4};
    auto matches = [&](uint64_t view, uint64_t proposal, uint64_t tenure) {
        proposed.view = view;
        proposed.maker = validators.at(*leader(validators.size(), tenure, view));
        return proposal_header_ok(proposed, proposal, justify, validators, tenure);
    };
    if (!matches(5, 5, 1) || !matches(4, 5, 2) || !matches(5, 9, 1) ||
        matches(4, 5, 1) || matches(3, 5, 2) || matches(2, 5, 1) ||
        matches(1, 5, 1) || matches(6, 5, 1) || matches(3, UINT64_MAX, 1) ||
        matches(5, 5, 0) || matches(9, 5, 1)) return 1;
    proposed.view = 4;
    proposed.maker = validators.at(1); // Leader of view 5, but not of view 4.
    if (proposal_header_ok(proposed, 5, justify, validators, 1)) return 1;
    justify.block[0] ^= 1;
    if (matches(5, 5, 1)) return 1;
    justify.block = proposed.parent;
    proposed.maker = validators.at(2);
    if (proposal_header_ok(proposed, 5, justify, validators, 1) ||
        proposal_header_ok(proposed, 5, justify, {}, 1)) return 1;

    std::ifstream views(std::filesystem::path(argv[1]).parent_path() / "profile-views.txt");
    unsigned checks = 0;
    for (std::string kind, rest; views >> kind; std::getline(views, rest)) {
        if (kind != "justify") continue;
        uint64_t view;
        bool allowed;
        if (!(views >> view >> justify.view >> std::boolalpha >> allowed) ||
            matches(view, view, 1) != allowed) return 1;
        ++checks;
    }
    if (checks != 8) return 1;

    std::vector<Header> chain;
    unsigned rejected = 0;
    for (std::string rule, name, hash, seal, hex; file >> rule >> name >> hash >> seal >> hex;) {
        std::vector<unsigned char> bytes;
        boost::algorithm::unhex(hex, std::back_inserter(bytes));
        auto h = decode_header(bytes);
        if (rule == "valid") {
            if (!h || h->number != chain.size()) return 1;
            if (!h->number && !rejects_bad_fields(bytes)) return 1;
            std::string actual;
            boost::algorithm::hex_lower(h->hash, std::back_inserter(actual));
            if (actual != hash) return 1;
            if (h->number == 1) {
                auto changed = bytes;
                changed.back() ^= 1; // Last byte of mobileRegistryRoot (element 24).
                auto other = decode_header(changed);
                if (!other || other->mobile_registry_root.back() != 1 ||
                    other->hash == h->hash || other->seal_hash == h->seal_hash) return 1;
                auto wrong = *h;
                ++wrong.number;
                if (links(wrong, chain.front(), chain.front().time, 8000)) return 1;
                wrong = *h;
                wrong.parent[0] ^= 1;
                if (links(wrong, chain.front(), chain.front().time, 8000)) return 1;
                wrong = *h;
                wrong.used = 1;
                if (links(wrong, chain.front(), chain.front().time, 8000)) return 1;
                for (auto field : {&Header::state_root, &Header::receipts_root, &Header::requests_hash,
                                   &Header::evidence_root}) {
                    wrong = *h;
                    (wrong.*field)[0] ^= 1;
                    if (links(wrong, chain.front(), chain.front().time, 8000)) return 1;
                }
                wrong = *h;
                wrong.bloom[0] ^= 1;
                if (links(wrong, chain.front(), chain.front().time, 8000)) return 1;
            }
            if (!chain.empty() && !links(*h, chain.back(), chain.front().time, 8000)) return 1;
            if (h->number && !check_evidence(*h, chain.back(), standard)) return 1;
            if (h->number && !check_committee(*h, validators, 1, chain)) return 1;
            if (h->number == 2) {
                if (check_committee(*h, std::span(validators).first(3), 1, chain)) return 1;
                auto malformed = bytes;
                auto extra = std::ranges::search(malformed, h->extra);
                if (extra.size() != 259) return 1;
                // Set an unused signer bit, then claim nine members in a one-byte bitmap.
                extra[162] |= 0x80;
                if (decode_header(malformed)) return 1;
                extra[162] &= 0x7f;
                extra[160] = 9;
                if (decode_header(malformed)) return 1;
                auto over = *h;
                over.used = over.limit + 1;
                if (links(over, chain.back(), chain.front().time, 8000)) return 1;
                auto stale = *h;
                stale.view = chain.back().view;
                if (links(stale, chain.back(), chain.front().time, 8000)) return 1;
            }
            chain.push_back(*h);
            for (size_t i = 0; i < bytes.size(); ++i)
                if (decode_header(std::span(bytes).first(i))) return 1;
            // Replace the first 32-byte string with a noncanonical long string.
            auto malformed = bytes;
            malformed[3] = 0xb8;
            malformed.insert(malformed.begin() + 4, 32);
            if (++malformed[2] == 0) ++malformed[1];
            if (decode_header(malformed)) return 1;
            bytes.push_back(0);
            if (decode_header(bytes)) return 1;
        } else if (name == "QC-names-a-non-ancestor" || name == "coinbase-not-the-leader") {
            if (!h || check_committee(*h, validators, 1, std::span(chain).first(2))) {
                std::cerr << name;
                return 1;
            }
            ++rejected;
        } else if (rule == "B1" || name == "QC-below-quorum" ||
                   (rule == "B3" && name != "coinbase-not-the-leader") ||
                   (rule == "B6" && name == "withdrawalsRoot-absent") ||
                   rule == "B8" || rule == "B9" || rule == "B12") {
            if (h) { std::cerr << name; return 1; }
            ++rejected;
        } else if (rule == "A23" || rule == "B14" ||
                   (rule == "B4" && name != "timestamp-beyond-floor(now)+2")) {
            if (!h || links(*h, chain.at(1), chain.front().time, 8000)) {
                std::cerr << name;
                return 1;
            }
            ++rejected;
        }
    }
    // AM44: a PrepareQC can raise the lock while the proposal awaits import.
    const auto& block = chain.at(2);
    justify = {chain[1].view, block.parent, 4};
    Certificate lock{block.view, block.hash, 4};
    if (!deferred_lock_ok(block, justify, lock, {})) return 1;
    lock.block = block.parent;
    if (!deferred_lock_ok(block, justify, lock, {})) return 1;
    lock.block = chain.front().hash;
    auto parents = std::span(chain).first(2);
    if (!deferred_lock_ok(block, justify, lock, parents) ||
        deferred_lock_ok(block, justify, lock, {}) ||
        deferred_lock_ok(block, justify, lock, parents.first(1))) return 1;
    auto broken = chain[1];
    broken.hash[0] ^= 1;
    if (deferred_lock_ok(block, justify, lock, std::span(&broken, 1))) return 1;
    lock.block[0] ^= 1;
    if (deferred_lock_ok(block, justify, lock, parents)) return 1;
    lock.view = justify.view;
    if (!deferred_lock_ok(block, justify, lock, {})) return 1;
    justify.block[0] ^= 1;
    if (deferred_lock_ok(block, justify, lock, parents)) return 1;
    std::cout << chain.size() << " valid, " << rejected << " rejected\n";
    return chain.size() != 3 || rejected != 21;
}
