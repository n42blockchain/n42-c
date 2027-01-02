#include "choice.hpp"
#include "operations.hpp"
#include "../beacon.hpp"
#include "../seal.hpp"
#include <algorithm>
#include <bit>
#include <boost/endian/conversion.hpp>
#include <ckzg.h>
#include <cstdio>
#include <openssl/sha.h>
#include <stdexcept>

namespace n42::cl {
std::set<size_t> custody_groups(Hash id, size_t count) {
    if (count > custody_group_count) throw std::invalid_argument("custody group count");
    std::set<size_t> groups;
    while (groups.size() < count) {
        Hash digest;
        SHA256(id.data(), id.size(), digest.data());
        groups.insert(digest[0] % custody_group_count);
        for (auto& byte : id) if (++byte) break;
    }
    return groups;
}

static Hash hash(const Value& v) {
    Hash h;
    std::ranges::copy(v.bytes, h.begin());
    return h;
}

static Choice::Checkpoint point(const Value& v) {
    return {get(v.children[0]), hash(v.children[1])};
}

std::array<unsigned char, 4> Choice::fork_digest(uint64_t epoch) const {
    using boost::endian::store_little_u64;
    const auto& state = blocks.at(anchor).state.children;
    const auto [since, limit] = blob_rule(blob_schedule, epoch);
    unsigned char params[16];
    store_little_u64(params, since);
    store_little_u64(params + 8, limit);
    Hash mask;
    SHA256(params, sizeof params, mask.data());
    auto version = state[3].children[1].bytes;
    if (epoch >= types.network.gloas_epoch) version.assign(types.network.gloas.begin(), types.network.gloas.end());
    auto digest = pair(Hash{version[0], version[1], version[2], version[3]}, hash(state[1]));
    std::array<unsigned char, 4> result;
    for (size_t i = 0; i < 4; ++i) result[i] = digest[i] ^ mask[i];
    return result;
}

const Schema& Choice::response_types(std::array<unsigned char, 4> digest) const {
    return later && digest == fork_digest(types.network.gloas_epoch) ? *later : types;
}

std::shared_ptr<const Schema> Choice::next_rules(const Schema& types) {
    const auto epoch = types.network.gloas_epoch;
    const auto slots = types.at("ProposerLookahead").limit / 2;
    if (types.at("BeaconState").progressive || epoch > UINT64_MAX / slots) return {};
    auto next = std::make_shared<Schema>(schema(slots == 8, true));
    next->network = types.network;
    return next;
}

bool Choice::advance(Value& state, uint64_t to) const {
    auto at = get(state.children[2]);
    if (!modern(at) && modern(to)) {
        if (at < fork_slot && !advance_slots(types, state, fork_slot - at)) return false;
        upgrade(*later, state);
        at = fork_slot;
    }
    return at == to || advance_slots(rules(to), state, to - at);
}

// The state of the head, for the keys and the fork versions that hold at the slot.
Value& Choice::signer(uint64_t at) {
    const auto id = head().id;
    auto& entry = blocks.at(id);
    return modern(at) && !modern(entry.slot) ? checkpoint({fork_slot / slots, id}) : entry.state;
}

Data Choice::local_status(uint64_t now) {
    using boost::endian::store_little_u64;
    const auto& state = blocks.at(anchor).state.children;
    auto at = get(state[2]);
    Data msg(92);
    std::ranges::copy(fork_digest((std::max(now, genesis) - genesis) / duration / slots), msg.begin());
    if (finalized.epoch) {
        auto& roots = state[5].children;
        auto boundary = finalized.epoch * slots;
        auto id = finalized.id == anchor && boundary < at ? hash(roots[boundary % roots.size()]) : finalized.id;
        std::ranges::copy(id, msg.begin() + 4);
    }
    store_little_u64(msg.data() + 36, finalized.epoch);
    auto current = head().id;
    std::ranges::copy(current, msg.begin() + 44);
    store_little_u64(msg.data() + 76, blocks.at(current).slot);
    store_little_u64(msg.data() + 84, at);
    return msg;
}

bool Choice::compatible(Bytes local, Bytes remote) const {
    using boost::endian::load_little_u64;
    if (local.size() != 92 || remote.size() != 92 || !std::ranges::equal(local.first(4), remote.first(4))) return false;
    auto epoch = load_little_u64(remote.data() + 36);
    auto head = load_little_u64(remote.data() + 76);
    auto id = remote.subspan(4, 32);
    if (epoch > UINT64_MAX / slots || load_little_u64(remote.data() + 84) > head ||
        (epoch > head / slots && !std::ranges::equal(id, remote.subspan(44, 32)))) return false;
    if (!head && !blocks.at(anchor).slot && !std::ranges::equal(remote.subspan(44, 32), anchor)) return false;
    if (!epoch) return std::ranges::equal(id, Hash{});
    if (epoch == finalized.epoch) return std::ranges::equal(id, local.subspan(4, 32));
    const auto& roots = blocks.at(anchor).state.children[5].children;
    auto at = blocks.at(anchor).slot;
    auto boundary = epoch * slots;
    return boundary >= at || at - boundary > roots.size() ||
           std::ranges::equal(id, roots[boundary % roots.size()].bytes);
}

Choice::Choice(const Schema& schema, Value state, const Value& block, uint64_t disable)
    : types(schema), disable_slashings(disable) {
    auto& b = block.children;
    if (root(types.at("BeaconState"), state) != hash(b[3])) throw std::invalid_argument("anchor state");
    genesis = get(state.children[0]);
    time = genesis + get(state.children[2]) * duration;
    anchor = root(types.at("BeaconBlock"), block);
    justified = finalized = best_justified = best_finalized = {slot()/slots, anchor};
    std::vector<int> unseen(gloas ? types.at("PayloadTimelinessCommittee").limit : 0, -1);
    blocks.emplace(anchor, Entry{std::move(state), {hash(b[2])}, get(b[0]), get(b[1]), justified.epoch,
                             true, false, unseen, unseen});
}

Choice::Node Choice::ancestor(Node n, uint64_t at) const {
    while (n.id != anchor && blocks.at(n.id).slot > at) n = blocks.at(n.id).parent;
    return n;
}

Value& Choice::checkpoint(Checkpoint cp) {
    auto& b = blocks.at(cp.id);
    if (b.slot >= cp.epoch * slots) return b.state;
    if (!advanced.contains(cp)) {
        auto state = b.state;
        if (!advance(state, cp.epoch * slots)) throw std::invalid_argument("checkpoint");
        advanced.emplace(cp, std::move(state));
    }
    return advanced.at(cp);
}

void Choice::update(Checkpoint j, Checkpoint f) {
    // A state can name blocks from before the anchor.
    if (j.epoch > justified.epoch && blocks.contains(j.id)) justified = j;
    if (f.epoch > finalized.epoch && blocks.contains(f.id)) finalized = f;
}

Verdict Choice::preference(const Value& input, uint64_t time_ms, uint64_t disparity, uint64_t fork_epoch, ForkVersion version) {
    auto& message = input.children[0];
    auto& p = message.children;
    auto id = hash(p[0]);
    auto proposal = get(p[1]), epoch = proposal / slots;
    auto start = epoch ? (epoch - 1) * slots : 0;
    auto dependent = start ? start - 1 : 0;
    if (preferences.contains({proposal, id}) || epoch < fork_epoch ||
        time_ms > (genesis + proposal * duration) * 1000 + disparity ||
        time_ms + disparity < (genesis + start * duration) * 1000 || !blocks.contains(id)) return Verdict::ignore;
    auto& block = blocks.at(id);
    if (block.slot > dependent) return Verdict::reject;
    if (head().id != id && std::ranges::none_of(blocks, [&](auto& item) {
        return item.second.parent.id == id && item.second.slot > dependent;
    })) return Verdict::ignore;
    auto state = block.state;
    if (!advance_slots(types, state, start - block.slot)) return Verdict::reject;
    auto& s = state.children;
    auto index = get(p[2]);
    if (get(s[37], proposal - start) != index || index >= s[11].children.size()) return Verdict::reject;
    auto domain = proposer_domain(version, hash(s[1]));
    domain[0] = 13;
    auto signing = pair(root(types.at("ProposerPreferences"), message), domain);
    if (!verify_bls_signature(s[11].children[index].children[0].bytes, signing, input.children[1].bytes))
        return Verdict::reject;
    preferences.emplace(std::pair{proposal, id}, message);
    return Verdict::valid;
}

void Choice::tick(uint64_t seconds) {
    auto old = slot();
    time = seconds;
    if (slot() > old) boost = {};
    if (slot()/slots > old/slots) update(best_justified, best_finalized);
}

void Choice::prune() {
    if (finalized.id == anchor) return;
    const auto at = blocks.at(finalized.id).slot;
    std::set<Hash> gone;
    for (auto& [id, entry] : blocks) if (entry.slot < at || ancestor({id}, at).id != finalized.id) gone.insert(id);
    for (auto& id : gone) blocks.erase(id);
    anchor = finalized.id;
    if (!blocks.contains(best_justified.id)) best_justified = justified;
    if (!blocks.contains(best_finalized.id)) best_finalized = finalized;
    std::erase_if(advanced, [&](auto& e) { return e.first.epoch < finalized.epoch || !blocks.contains(e.first.id); });
    auto unknown = [&](auto& e) { return !blocks.contains(e.first); };
    std::erase_if(payload_validity, unknown);
    std::erase_if(builder_exits, unknown);
    std::erase_if(gloas_columns, unknown);
    std::erase_if(seen_envelopes, unknown);
    aggregates.clear(); // Only saves work for votes that come twice.
    const auto first = finalized.epoch * slots;
    auto old = [&](auto& e) { return std::get<0>(e) < first; };
    std::erase_if(proposer_slots, old);
    std::erase_if(fulu_columns, old);
    auto old_epoch = [&](auto& e) { return e.first < finalized.epoch; };
    std::erase_if(attester_epochs, old_epoch);
    std::erase_if(aggregator_epochs, old_epoch);
}

static const KZGSettings& settings() {
    static const KZGSettings setup = [] {
        KZGSettings out{};
        auto* file = std::fopen(KZG_SETUP, "r");
        if (!file) throw std::runtime_error("KZG setup file");
        auto result = load_trusted_setup_file(&out, file, 0);
        std::fclose(file);
        if (result != C_KZG_OK) throw std::runtime_error("KZG setup");
        return out;
    }();
    return setup;
}

static bool included(const Schema& types, const Value& commitments, const Value& header, const Value& branch) {
    auto h = root(types.at("BlobKZGCommitments"), commitments);
    unsigned field = 11; // blob_kzg_commitments in Fulu BeaconBlockBody
    for (auto& sibling : branch.children) {
        h = field & 1 ? pair(hash(sibling), h) : pair(h, hash(sibling));
        field >>= 1;
    }
    return h == hash(header.children[4]);
}

struct ColumnBatch {
    std::vector<Bytes48> commitments, proofs;
    std::vector<uint64_t> indices;
    std::vector<Cell> cells;

    bool add(uint64_t index, const Value& blobs, const Value& column, const Value& proof, const Data* bitmap = nullptr) {
        auto size = column.children.size();
        if (index >= CELLS_PER_EXT_BLOB || !size || size != proof.children.size() ||
            blobs.children.size() != (bitmap ? bit_length(*bitmap) : size)) return false;
        size_t pos = 0;
        for (size_t i = 0; i < blobs.children.size(); ++i) {
            if (bitmap && !((*bitmap)[i/8] & (1 << (i%8)))) continue;
            if (pos == size) return false;
            indices.push_back(index);
            std::ranges::copy(column.children[pos].bytes, cells.emplace_back().bytes);
            std::ranges::copy(blobs.children[i].bytes, commitments.emplace_back().bytes);
            std::ranges::copy(proof.children[pos++].bytes, proofs.emplace_back().bytes);
        }
        return pos == size;
    }

    bool valid() const {
        bool good = false;
        return !cells.empty() && verify_cell_kzg_proof_batch(&good, commitments.data(), indices.data(),
            cells.data(), proofs.data(), cells.size(), &settings()) == C_KZG_OK && good;
    }
};

Verdict verify_columns(const Schema& types, const Hash& id, std::span<const Value> columns,
                       const Value* bid, const std::set<size_t>& samples) {
    auto missing = samples;
    ColumnBatch batch;
    for (auto& column : columns) {
        auto& c = column.children;
        auto index = get(c[0]);
        if (bid) {
            if (hash(c[4]) != id || get(c[3]) != get(bid->children[7]) ||
                !batch.add(index, bid->children[10], c[1], c[2])) return Verdict::reject;
        } else {
            auto& header = c[4].children[0];
            if (root(types.at("BeaconBlockHeader"), header) != id || !included(types, c[2], header, c[5]) ||
                !batch.add(index, c[2], c[1], c[3])) return Verdict::reject;
        }
        missing.erase(index);
    }
    if (!columns.empty() && !batch.valid()) return Verdict::reject;
    return missing.empty() && !columns.empty() ? Verdict::valid : Verdict::ignore;
}

bool matches_envelope(const Schema& types, const Hash& id, const Value& block, const Value& envelope) {
    const auto& b = block.children;
    const auto& bid = b[4].children[10].children[0].children;
    const auto& msg = envelope.children[0].children;
    return hash(msg[3]) == id && msg[4].bytes == b[2].bytes && get(msg[2]) == get(bid[6]) &&
           get(msg[0].children[18]) == get(b[0]) && msg[0].children[12].bytes == bid[2].bytes &&
           execution_hash_matches(types, envelope.children[0]);
}

size_t Choice::max_blobs(uint64_t at) const {
    return blob_rule(blob_schedule, at / slots).second;
}

Verdict Choice::column_gossip(const Value& input, uint64_t now, uint64_t skew, uint64_t subnet,
                              const Value* group) {
    auto& c = input.children;
    auto index = group ? subnet : get(c[0]);
    auto size = c[1].children.size();
    const Data* bits = group ? &c[0].bytes : nullptr;
    const bool gloas = group ? this->gloas : c.size() == 5; // Five fields in Gloas, six in Fulu.
    const auto& types = gloas && later ? *later : this->types;
    bool has_header = !gloas && (!group || !c[3].children.empty());
    if (bits) {
        size_t count = 0;
        for (auto byte : *bits) count += std::popcount(byte);
        if (count != size + 1 || c[2].children.size() != size || (!size && !has_header)) return Verdict::reject;
    }
    auto future = [&](uint64_t at) {
        return now + skew < genesis * 1000 || at > (now + skew - genesis * 1000) / (duration * 1000);
    };
    ColumnBatch batch;
    if (gloas) {
        auto id = hash(group ? group->children[0] : c[4]);
        auto at = get(group ? group->children[1] : c[3]);
        if (!group && gloas_columns.contains({id, index})) return Verdict::ignore;
        if (!group && index % 128 != subnet) return Verdict::reject;
        if (!group && (future(at) || at <= finalized.epoch * slots)) return Verdict::ignore;
        if (blocks_without_state.contains(id)) return Verdict::reject;
        if (!blocks.contains(id)) return Verdict::ignore;
        auto& block = blocks.at(id);
        if (at != block.slot || !modern(at)) return Verdict::reject;
        auto& blobs = block.state.children[43].children[10];
        if (!batch.add(index, blobs, c[1], c[2], bits) || !batch.valid()) return Verdict::reject;
        if (!group) gloas_columns.emplace(id, index);
        return Verdict::valid;
    }

    auto id = group ? hash(group->children[0]) : root(types.at("BeaconBlockHeader"), c[4].children[0]);
    if (!has_header && !column_headers.contains(id)) return Verdict::ignore;
    auto& fields = !group ? c : has_header ? c[3].children[0].children : column_headers.at(id).children;
    auto& blobs = fields[group ? 0 : 2];
    auto& signed_header = fields[group ? 1 : 4];
    auto& header = signed_header.children[0];
    auto& h = header.children;
    auto at = get(h[0]), proposer = get(h[1]);
    auto key = std::tuple{at, proposer, index};
    if (!group && fulu_columns.contains(key)) return Verdict::ignore;
    if (!group && (index != subnet || !batch.add(index, blobs, c[1], c[3]))) return Verdict::reject;
    if (group && has_header) {
        if (root(types.at("BeaconBlockHeader"), header) != id) return Verdict::reject;
        if (column_headers.contains(id)) {
            auto& type = types.at("PartialDataColumnHeader");
            if (root(type, column_headers.at(id)) != root(type, c[3].children[0])) return Verdict::reject;
        }
    }
    if (has_header && (blobs.children.empty() || blobs.children.size() > max_blobs(at))) return Verdict::reject;
    if (future(at) || at <= finalized.epoch * slots) return Verdict::ignore;
    if (modern(at)) return Verdict::reject;
    if (has_header) {
        auto parent = hash(h[2]);
        if (blocks_without_state.contains(parent)) return Verdict::reject;
        if (!blocks.contains(parent)) return Verdict::ignore;
        auto& entry = blocks.at(parent);
        if (at <= entry.slot || ancestor({parent}, finalized.epoch * slots).id != finalized.id ||
            !verify_block_signature(types, blocks.at(head().id).state, signed_header, true) ||
            !included(types, blobs, header, fields[group ? 2 : 5])) return Verdict::reject;
        auto state = entry.state;
        if (!advance_slots(types, state, at - entry.slot) || proposer_index(types, state) != proposer) return Verdict::reject;
        if (group) column_headers[id] = c[3].children[0];
    }
    if (group && size && !batch.add(index, blobs, c[1], c[2], bits)) return Verdict::reject;
    if (size && !batch.valid()) return Verdict::reject;
    if (!group) fulu_columns.insert(key);
    return Verdict::valid;
}

bool Choice::block(const Value& signed_block, const Engine& engine, std::span<const Value> columns) {
    auto& block = signed_block.children[0];
    auto& b = block.children;
    auto& body = b[4].children;
    const auto at = get(b[0]);
    const bool gloas = modern(at);
    const auto& types = rules(at);
    auto id = root(types.at("BeaconBlock"), block);
    if (blocks.contains(id)) return true;
    Node parent{hash(b[2])};
    if (!blocks.contains(parent.id) || at > slot() || at <= finalized.epoch * slots ||
        ancestor(parent, finalized.epoch * slots).id != finalized.id ||
        (at/slots >= disable_slashings && !body[4].children.empty())) return false;
    auto& previous = blocks.at(parent.id);
    const bool crossing = gloas && !modern(previous.slot);
    if (gloas && !crossing) { // A block from before the fork has its payload in itself.
        parent.status = body[10].children[0].children[0].bytes == previous.state.children[43].children[2].bytes
                      ? full : empty;
        if (parent.status == full && !previous.verified) return false;
    }
    if (invalid(parent)) return false;
    if (!gloas && (!body[11].children.empty() || !columns.empty()) &&
        verify_columns(types, id, columns, nullptr, samples) != Verdict::valid) return false;
    auto state = previous.state;
    Votes changes;
    if (crossing && !advance(state, fork_slot)) return false;
    if (!apply_block(types, state, signed_block, engine, changes, crossing,
                     [&](const Value& att) { return valid_vote(att); }, max_blobs(at))) return false;
    auto elapsed = (time - genesis) % duration;
    bool first = boost == Hash{} && slot() == at && elapsed * (gloas ? 4 : 3) < duration;
    auto epoch = slot()/slots;
    auto dependent = epoch > 1 ? (epoch-1)*slots-1 : 0;
    bool boostable = first && ancestor(head(), dependent).id == ancestor(parent, dependent).id;
    auto& s = state.children;
    auto j = point(s[19]), f = point(s[20]);
    auto saved = std::array{s[17], s[18], s[19], s[20]};
    process_epoch_step(types, state, "justification_and_finalization");
    auto pulled = point(s[19]), final = point(s[20]);
    std::move(saved.begin(), saved.end(), s.begin()+17);
    std::vector<int> unseen(gloas ? types.at("PayloadTimelinessCommittee").limit : 0, -1);
    blocks.emplace(id, Entry{std::move(state), parent, at, get(b[1]), pulled.epoch,
                             slot() == at && elapsed * 4 < duration * 3, false, unseen, unseen, slot() != at || elapsed * 4 >= duration});
    votes.accept(changes, gloas ? 1 : slots);
    if (gloas) for (auto& a : body[11].children) {
        auto& data = a.children[1];
        auto& target = blocks.at(hash(data.children[0]));
        if (get(data.children[1]) != target.slot || !modern(target.slot)) continue;
        auto& ptc = target.state.children[45].children[slots + target.slot % slots];
        target.notify(data, ptc, a.children[0], true);
    }
    if (boostable) boost = id;
    update(j, f);
    if (pulled.epoch > best_justified.epoch) best_justified = pulled;
    if (final.epoch > best_finalized.epoch) best_finalized = final;
    if (at/slots < epoch) update(pulled, final);
    return true;
}

Hash Choice::payload_block(Node n) const {
    while (n.id != anchor && n.status != full && modern(blocks.at(n.id).slot)) n = blocks.at(n.id).parent;
    return n.id;
}

Hash Choice::payload_hash(Node n) const {
    auto& entry = blocks.at(n.id);
    auto& s = entry.state.children;
    return hash(!modern(entry.slot) ? s[24].children[12] : n.status == full ? s[43].children[2] : s[24]);
}

bool Choice::invalid(Node n) const {
    for (;; n = blocks.at(n.id).parent) {
        const auto it = payload_validity.find(n.id);
        if (it != payload_validity.end() && !it->second && (n.status == full || !modern(blocks.at(n.id).slot))) return true;
        if (n.id == anchor) return false;
    }
}

void Choice::mark_valid(Hash n) {
    for (; n != anchor && !payload_validity.contains(n); n = payload_block(blocks.at(n).parent)) payload_validity[n] = true;
}

// Invalidates the branch starting just after the last valid execution hash.
void Choice::invalidate(const Hash& id, const Hash& parent, std::optional<Hash> latest_valid) {
    payload_validity[id] = false;
    auto first = id;
    if (latest_valid) for (auto n = parent; ; n = payload_block(blocks.at(n).parent)) {
        if (payload_hash({n, full}) == *latest_valid) {
            mark_valid(n);
            break;
        }
        if (n == anchor || payload_validity.contains(n)) {
            first = id;
            break;
        }
        first = n;
    }
    if (!blocks.contains(first)) return;
    auto at = blocks.at(first).slot;
    for (auto& [root, entry] : blocks) if (entry.slot >= at) {
        const auto base = ancestor({root}, at);
        if (base.id != first || (root != first && base.status == empty)) continue;
        payload_validity[root] = false;
        if (root == first && modern(at)) continue;
        if (boost == root) boost = {};
    }
}

void Choice::judge(const Hash& id, PayloadStatus status, std::optional<Hash> latest_valid) {
    if (status == PayloadStatus::valid) mark_valid(id);
    if (status == PayloadStatus::invalid && id != anchor) invalidate(id, payload_block(blocks.at(id).parent), latest_valid);
}

bool Choice::sync_block(const Value& signed_block, PayloadStatus status, std::optional<Hash> latest_valid,
                        std::span<const Value> columns) {
    auto& message = signed_block.children[0];
    if (modern(get(message.children[0]))) return false;
    auto id = root(types.at("BeaconBlock"), message);
    auto parent = hash(message.children[2]);
    if (!blocks.contains(parent) || (payload_validity.contains(parent) && !payload_validity.at(parent)))
        return false;
    if (status == PayloadStatus::invalid) {
        invalidate(id, parent, latest_valid);
        return false;
    }
    if (payload_validity.contains(id) && !payload_validity.at(id)) return false;
    if (!block(signed_block, [](const Value&) { return true; }, columns)) return false;
    if (status == PayloadStatus::valid) mark_valid(id);
    return true;
}

bool Choice::valid_vote(const Value& att) const {
    auto& d = att.children[1].children;
    auto target = point(d[4]);
    auto at = get(d[0]), index = get(d[1]);
    auto id = hash(d[2]);
    if (at/slots != target.epoch || at >= slot() ||
        !blocks.contains(id) || !blocks.contains(target.id) || blocks.at(id).slot > at ||
        ancestor({id}, target.epoch * slots).id != target.id) return false;
    const auto& entry = blocks.at(id);
    if (modern(at) && (index > 1 || (index && (entry.slot == at || (modern(entry.slot) && !entry.verified))))) return false;
    return true;
}

bool Choice::attestation(const Value& att) {
    auto& d = att.children[1].children;
    auto target = point(d[4]);
    auto epoch = slot()/slots;
    if (target.epoch > epoch || epoch - target.epoch > 1 || !valid_vote(att)) return false;
    std::vector<size_t> voters;
    auto& state = checkpoint(target);
    if (!verify_vote(rules_of(state), state, att, voters)) return false;
    Votes::Message vote{get(d[0]), hash(d[2]), get(d[1]) == 1};
    for (auto i : voters) votes.record(i, vote, modern(vote.slot) ? 1 : slots);
    return true;
}

bool Choice::slashing(const Value& proof) {
    auto& state = blocks.at(justified.id).state;
    return process_attester_slashing(rules_of(state), state, proof, votes, false);
}

bool Choice::envelope(const Value& signed_payload, const Engine& engine, std::span<const Value> columns) {
    auto id = hash(signed_payload.children[0].children[3]);
    if (!blocks.contains(id) || !modern(blocks.at(id).slot)) return false;
    auto& state = blocks.at(id).state;
    const auto& types = rules_of(state);
    auto& bid = state.children[43];
    // Only test vectors may leave samples empty to skip the availability check.
    if (!samples.empty() && !bid.children[10].children.empty() &&
        verify_columns(types, id, columns, &bid, samples) != Verdict::valid) return false;
    if (!verify_envelope(types, state, signed_payload, engine)) return false;
    auto& e = signed_payload.children[0].children;
    payload_gas_limits[hash(e[0].children[12])] = get(e[0].children[7]);
    builder_exits[id] = e[1].children[4];
    blocks.at(id).verified = true;
    return true;
}

bool Choice::Entry::notify(const Value& data, const Value& ptc, const Value& voters, bool aggregate) {
    std::set<uint64_t> members;
    if (aggregate) {
        for (size_t i = 0; i < presence.size(); ++i)
            if (voters.bytes[i/8] & (1 << (i%8))) members.insert(get(ptc, i));
    } else members.insert(get(voters));
    bool found = false;
    for (size_t i = 0; i < presence.size(); ++i) if (members.contains(get(ptc, i))) {
        presence[i] = data.children[2].bytes[0];
        availability[i] = data.children[3].bytes[0];
        found = true;
    }
    return found;
}

Verdict Choice::attestation_gossip(const Value& input, uint64_t now, uint64_t skew, std::optional<uint64_t> subnet) {
    auto& att = subnet ? input : input.children[0].children[1];
    auto& a = att.children;
    auto& data = a[subnet ? 2 : 1];
    auto& d = data.children;
    auto at = get(d[0]), index = get(d[1]), epoch = at / slots;
    auto target = point(d[4]);
    auto key = std::pair{target.epoch, get(subnet ? a[1] : input.children[0].children[0])};
    if (subnet && attester_epochs.contains(key)) return Verdict::ignore;
    if (index > unsigned(modern(at))) return Verdict::reject;
    std::pair<Hash, Data> cache;
    if (!subnet) {
        int committees = 0;
        for (auto byte : a[3].bytes) committees += std::popcount(byte);
        if (committees != 1) return Verdict::reject;
        cache = {root(types.at("AttestationData"), data), a[3].bytes};
        if (auto it = aggregates.find(cache); it != aggregates.end())
            for (auto& bits : it->second)
                if (bit_length(bits) == bit_length(a[0].bytes) &&
                    std::ranges::equal(bits, a[0].bytes, [](auto x, auto y) { return (x & y) == y; }))
                    return Verdict::ignore;
        if (aggregator_epochs.contains(key)) return Verdict::ignore;
    }
    auto id = hash(d[2]);
    if (blocks_without_state.contains(id)) return Verdict::reject;
    if (!blocks.contains(id) || now + skew < genesis * 1000 || at > (now + skew - genesis * 1000) / (duration * 1000) ||
        now > (genesis + (epoch + 2) * slots * duration) * 1000 + skew) return Verdict::ignore;
    if (target.epoch != epoch) return Verdict::reject;
    std::vector<size_t> voters;
    auto& state = checkpoint({epoch, id});
    if (!verify_vote(rules_of(state), state, att, voters, subnet, subnet ? nullptr : &input) ||
        ancestor({id}, epoch * slots).id != target.id) return Verdict::reject;
    if (ancestor({id}, finalized.epoch * slots).id != finalized.id) return Verdict::ignore;
    if (index) {
        if (blocks.at(id).slot == at) return Verdict::reject;
        if ((modern(blocks.at(id).slot) && !blocks.at(id).verified) || !payload_validity.contains(id)) return Verdict::ignore;
        if (!payload_validity.at(id)) return Verdict::reject;
    }
    if (subnet) attester_epochs.insert(key);
    else {
        aggregator_epochs.insert(key);
        aggregates[cache].push_back(a[0].bytes);
    }
    return Verdict::valid;
}

Verdict Choice::block_gossip(const Value& input, uint64_t now, uint64_t skew) {
    auto& b = input.children[0].children;
    auto& body = b[4].children;
    auto at = get(b[0]), proposer = get(b[1]);
    const bool gloas = modern(at);
    const auto& types = rules(at);
    if (proposer_slots.contains({at, proposer})) return Verdict::ignore;
    if (at / slots >= disable_slashings && !body[4].children.empty()) return Verdict::reject;
    if (now + skew < genesis * 1000 || at > (now + skew - genesis * 1000) / (duration * 1000) ||
        at <= finalized.epoch * slots) return Verdict::ignore;
    auto id = hash(b[2]);
    if (blocks_without_state.contains(id))
        return !gloas && payload_validity.contains(id) ? Verdict::ignore : Verdict::reject;
    if (!blocks.contains(id) || (!gloas && payload_validity.contains(id) && !payload_validity.at(id)))
        return Verdict::ignore;
    if (!verify_block_signature(types, signer(at), input)) return Verdict::reject;
    auto& parent = blocks.at(id);
    if (gloas) {
        auto& bid = body[10].children[0].children;
        const bool whole = !modern(parent.slot);
        const auto& last = whole ? parent.state.children[24].children[12].bytes : parent.state.children[43].children[2].bytes;
        bool builds_full = bid[0].bytes == last;
        if (builds_full && !whole && !parent.verified) return Verdict::ignore;
        if (bid[10].children.size() > max_blobs(at) || bid[1].bytes != b[2].bytes ||
            (!builds_full && (whole || bid[0].bytes != parent.state.children[24].bytes))) return Verdict::reject;
    } else if (get(body[9].children[9]) != genesis + at * duration || body[11].children.size() > max_blobs(at))
        return Verdict::reject;
    if (at <= parent.slot || ancestor({id}, finalized.epoch * slots).id != finalized.id) return Verdict::reject;
    auto state = parent.state;
    if (!advance(state, at) || proposer_index(types, state) != proposer) return Verdict::reject;
    proposer_slots.emplace(at, proposer);
    return Verdict::valid;
}

Verdict Choice::bid_gossip(const Value& input, uint64_t now, uint64_t skew, uint64_t due) {
    auto& b = input.children[0].children;
    auto at = get(b[7]), value = get(b[8]), builder = get(b[6]), epoch = at / slots;
    auto parent = hash(b[1]), payload = hash(b[0]);
    auto key = std::tuple{at, payload, parent};
    auto seen = bids.find(key);
    if (seen != bids.end() && value <= seen->second.best) return Verdict::ignore;
    auto current = [&](uint64_t s) { return current_slot(s, genesis * 1000, now, duration * 1000, skew); };
    if (!at || (!current(at) && !current(at - 1)) || now < (genesis + (at - 1) * duration) * 1000 + due)
        return Verdict::ignore;
    if (get(b[9]) || b[2].bytes == b[0].bytes || b[10].children.size() > max_blobs(at))
        return Verdict::reject;
    if (!blocks.contains(parent))
        return blocks_without_state.contains(parent) && at <= blocks_without_state.at(parent) ? Verdict::reject : Verdict::ignore;
    auto& block = blocks.at(parent);
    if (at <= block.slot) return Verdict::reject;
    if (epoch > block.slot / slots + 1) return Verdict::ignore;
    auto dependent = ancestor({parent}, epoch > 1 ? (epoch - 1) * slots - 1 : 0);
    auto pref = preferences.find({at, dependent.id});
    if (pref == preferences.end() || !payload_gas_limits.contains(payload)) return Verdict::ignore;
    auto& prefs = pref->second.children;
    auto limit = payload_gas_limits.at(payload);
    auto step = std::max<uint64_t>(1, limit / 1024) - 1;
    if (b[4].bytes != prefs[3].bytes || get(b[5]) != std::clamp(get(prefs[4]), limit - step, limit + step))
        return Verdict::ignore;

    auto tip = head();
    auto& h = blocks.at(tip.id);
    auto& bid = h.state.children[43].children;
    if (parent == h.parent.id && b[0].bytes == bid[0].bytes) {
        if (h.slot + 1 != at || (!h.late && std::ranges::none_of(blocks, [&](auto& item) {
            return item.first != tip.id && item.second.slot == h.slot && item.second.proposer == h.proposer;
        }))) return Verdict::ignore;
    } else {
        auto negative = [](auto& votes) { return size_t(std::ranges::count(votes, 0)) > votes.size()/2; };
        bool use_full = tip.status == full && (h.slot + 1 != at || (!negative(h.presence) && !negative(h.availability)));
        if (parent != tip.id || b[0].bytes != bid[use_full ? 2 : 0].bytes) return Verdict::ignore;
    }
    auto& mixes = block.state.children[13].children;
    if (b[3].bytes != mixes[block.slot / slots % mixes.size()].bytes) return Verdict::reject;
    auto state = block.state;
    if (!advance_slots(types, state, at - block.slot)) return Verdict::reject;
    auto count = seen != bids.end() && seen->second.counts.contains(builder) ? seen->second.counts.at(builder) : 0;
    bool extends = b[0].bytes == state.children[43].children[2].bytes;
    if (extends && !block.verified) return Verdict::ignore;
    auto verdict = validate_builder_bid(types, state, input, count, extends ? &builder_exits.at(parent) : nullptr);
    if (verdict == Verdict::valid) {
        auto& accepted = bids[key];
        accepted.best = value;
        ++accepted.counts[builder];
    }
    return verdict;
}

Verdict Choice::envelope_gossip(const Value& input) {
    auto& e = input.children[0].children;
    auto& p = e[0].children;
    auto id = hash(e[3]);
    auto key = std::pair{id, get(e[2])};
    if (seen_envelopes.contains(key)) return Verdict::ignore;
    if (blocks_without_state.contains(id)) return Verdict::reject;
    if (!blocks.contains(id) || get(p[18]) < finalized.epoch * slots) return Verdict::ignore;
    auto& block = blocks.at(id);
    if (!modern(block.slot)) return Verdict::reject;
    const auto& types = rules_of(block.state);
    auto limit = get(block.state.children[43].children[5]);
    for (auto parent = block.parent; blocks.contains(parent.id); parent = blocks.at(parent.id).parent) {
        const auto& before = blocks.at(parent.id);
        if (modern(before.slot) && parent.status != full) continue;
        limit = get(modern(before.slot) ? before.state.children[43].children[5] : before.state.children[24].children[7]);
        if (limit >= 1024) limit += limit / 1024 - 1;
        break;
    }
    if (p[13].children.size() > limit / 4096 ||
        !verify_envelope(types, block.state, input, [&](auto& m) { return execution_hash_matches(types, m); }))
        return Verdict::reject;
    seen_envelopes.insert(key);
    return Verdict::valid;
}

Verdict Choice::payload_gossip(const Value& message, uint64_t time_ms, uint64_t disparity, uint64_t fork_epoch) {
    auto& data = message.children[1].children;
    auto at = get(data[1]), index = get(message.children[0]);
    if (at / slots < fork_epoch) return Verdict::reject;
    if (payload_voters.contains({at, index}) || !current_slot(at, genesis * 1000, time_ms, duration * 1000, disparity))
        return Verdict::ignore;
    auto id = hash(data[0]);
    if (blocks_without_state.contains(id)) return Verdict::reject;
    if (!blocks.contains(id) || blocks.at(id).slot != at) return Verdict::ignore;
    if (!modern(at)) return Verdict::reject;
    auto& state = blocks.at(id).state;
    auto& ptc = state.children[45].children[slots + at % slots];
    for (size_t i = 0; i < ptc.bytes.size()/8; ++i) if (get(ptc, i) == index) {
        if (!verify_payload_vote(rules_of(state), state, message)) return Verdict::reject;
        payload_voters.emplace(at, index);
        return Verdict::valid;
    }
    return Verdict::reject;
}

bool Choice::payload_vote(const Value& message) {
    auto& data = message.children[1];
    auto id = hash(data.children[0]);
    if (!blocks.contains(id)) return false;
    auto& b = blocks.at(id);
    if (b.slot != get(data.children[1])) return true;
    if (b.slot != slot() || !modern(b.slot) || !verify_payload_vote(rules_of(b.state), b.state, message)) return false;
    auto& ptc = b.state.children[45].children[slots + b.slot % slots];
    return b.notify(data, ptc, message.children[0], false);
}

Choice::Node Choice::head(std::map<Node, uint64_t>* leaves) {
    auto& state = checkpoint(justified);
    auto& registry = state.children[11].children;
    std::map<Node, uint64_t> scores;
    auto support = [&](Node n, uint64_t amount) {
        while (blocks.contains(n.id)) {
            if (n.status != pending) scores[n] += amount;
            scores[{n.id}] += amount;
            if (n.id == justified.id) break;
            n = blocks.at(n.id).parent;
        }
    };
    const bool refused = std::ranges::any_of(payload_validity, [](auto& p) { return !p.second; });
    uint64_t total = 0;
    for (size_t i = 0; i < registry.size(); ++i) {
        auto& v = registry[i].children;
        if (!active(v, get(state.children[2])/slots) || v[3].bytes[0]) continue;
        auto balance = get(v[2]);
        total += balance;
        if (!votes.latest.contains(i) || votes.equivocating.contains(i)) continue;
        auto& msg = votes.latest.at(i);
        if (!blocks.contains(msg.root)) continue;
        Node n{msg.root};
        if (const auto at = blocks.at(msg.root).slot; modern(at) && at < msg.slot) n.status = msg.payload ? full : empty;
        if (refused && invalid(n)) continue;
        support(n, balance);
    }
    auto committee = std::max<uint64_t>(total, 1000000000) / slots;
    if (boost != Hash{}) {
        auto& b = blocks.at(boost);
        auto& parent = blocks.at(b.parent.id);
        bool apply = true;
        if (modern(parent.slot) && parent.slot + 1 == b.slot &&
            scores[{b.parent.id}] + equivocating_balance(rules_of(parent.state), parent.state, state, votes) < committee * 20 / 100) {
            for (auto& [id, other] : blocks)
                if (id != b.parent.id && other.ptc_timely && other.slot == parent.slot &&
                    other.proposer == parent.proposer) apply = false;
        }
        if (apply) support({boost}, committee * 40 / 100);
    }
    auto previous = [&](Node n) { return n.status != pending && blocks.at(n.id).slot + 1 == slot(); };
    auto weight = [&](Node n) { return previous(n) ? 0 : scores[n]; };
    auto majority = [](const auto& v) { return size_t(std::ranges::count(v, 1)) > v.size()/2; };
    auto rank = [&](Node n) {
        int status = n.status;
        if (previous(n)) {
            auto& b = blocks.at(n.id);
            bool extend = (majority(b.presence) && majority(b.availability)) || boost == Hash{} ||
                          blocks.at(boost).parent != Node{n.id, empty};
            status = n.status == empty ? 1 : extend ? 2 : 0;
        }
        return std::tuple(weight(n), n.id, status);
    };
    std::map<Node, std::vector<Node>> children;
    for (auto& [id, b] : blocks) {
        children[b.parent].push_back({id});
        if (modern(b.slot)) {
            children[{id}].push_back({id, empty});
            if (b.verified) children[{id}].push_back({id, full});
        }
    }
    auto viable = [&](auto& self, Node n) -> bool {
        if (payload_validity.contains(n.id) && !payload_validity.at(n.id) &&
            (n.status == full || !modern(blocks.at(n.id).slot))) return false;
        auto& list = children[n];
        if (!list.empty()) {
            std::erase_if(list, [&](Node c) { return !self(self, c); });
            return !list.empty();
        }
        auto& b = blocks.at(n.id);
        auto epoch = slot()/slots;
        auto source = epoch > b.slot/slots ? b.pulled : point(b.state.children[19]).epoch;
        if (justified.epoch && source != justified.epoch && source + 2 < epoch) return false;
        if (finalized.epoch && ancestor(n, finalized.epoch * slots).id != finalized.id) return false;
        if (leaves) leaves->emplace(n, weight(n));
        return true;
    };
    Node result{justified.id};
    if (!viable(viable, result) && modern(blocks.at(justified.id).slot)) return {justified.id, empty};
    while (!children[result].empty()) result = std::ranges::max(children[result], {}, rank);
    return result;
}
}
