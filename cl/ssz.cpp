#include "ssz.hpp"
#include <algorithm>
#include <bit>
#include <boost/endian/conversion.hpp>
#include <openssl/sha.h>
#include <stdexcept>

namespace n42::cl {
using namespace boost::endian;

static void require(bool ok) {
    if (!ok) throw std::invalid_argument("invalid SSZ");
}

static size_t bit_length(Bytes b) {
    require(!b.empty() && b.back());
    return (b.size() - 1) * 8 + std::bit_width(b.back()) - 1;
}

static bool packed(const Type& t) {
    return t.kind == scalar || t.kind == boolean || t.kind == bits || t.kind == bitlist ||
           (t.kind != container && t.fields.front()->kind == scalar);
}

static const Type& field(const Type& t, size_t i) {
    return *t.fields[t.kind == container ? i : 0];
}

static size_t header_size(const Type& t, size_t count) {
    size_t header = 0;
    for (size_t i = 0; i < count; ++i) {
        auto size = field(t, i).fixed;
        header += size ? size : 4;
    }
    return header;
}

Value decode(const Type& t, Bytes b) {
    if (t.fixed) require(b.size() == t.fixed);
    if (t.kind == boolean) require(b.front() <= 1);
    if (t.kind == bits && t.limit % 8) require(!(b.back() >> (t.limit % 8)));
    if (t.kind == bitlist) require(bit_length(b) <= t.limit);
    size_t count = t.kind == container ? t.fields.size() : t.limit;
    if (t.kind == list_type) {
        size_t width = field(t, 0).fixed;
        if (width) {
            require(b.size() % width == 0);
            count = b.size() / width;
        } else {
            if (b.empty()) return {};
            require(b.size() >= 4);
            auto first = load_little_u32(b.data());
            require(first && first % 4 == 0 && first <= b.size());
            count = first / 4;
        }
        require(count <= t.limit);
    }
    if (packed(t)) return {Data(b.begin(), b.end()), {}};

    Value value;
    size_t pos = 0, start = 0, previous = count;
    value.children.resize(count);
    for (size_t i = 0; i < count; ++i) {
        auto& f = field(t, i);
        auto width = f.fixed ? f.fixed : 4;
        require(width <= b.size() - pos);
        if (f.fixed) value.children[i] = decode(f, b.subspan(pos, width));
        else {
            auto offset = load_little_u32(b.data() + pos);
            require(offset >= start && offset <= b.size());
            if (previous == count) require(offset == header_size(t, count));
            else value.children[previous] = decode(field(t, previous), b.subspan(start, offset - start));
            start = offset;
            previous = i;
        }
        pos += width;
    }
    if (previous != count) value.children[previous] = decode(field(t, previous), b.subspan(start));
    else require(pos == b.size());
    return value;
}

Data encode(const Type& t, const Value& value) {
    if (packed(t)) return value.bytes;
    Data out, tail;
    auto header = header_size(t, value.children.size());
    for (size_t i = 0; i < value.children.size(); ++i) {
        auto& f = field(t, i);
        auto data = encode(f, value.children[i]);
        if (f.fixed) append(out, data);
        else {
            require(header + tail.size() <= UINT32_MAX);
            out.resize(out.size() + 4);
            store_little_u32(out.data() + out.size() - 4, header + tail.size());
            append(tail, data);
        }
    }
    append(out, tail);
    return out;
}

static Hash pair(const Hash& a, const Hash& b) {
    std::array<Hash, 2> input{a, b};
    Hash h;
    if (!SHA256(input.front().data(), 64, h.data())) throw std::runtime_error("SHA256 unavailable");
    return h;
}

static Hash tree(std::span<Hash> chunks, size_t limit) {
    static const auto zero = [] {
        std::array<Hash, 64> z{};
        for (size_t i = 1; i < z.size(); ++i) z[i] = pair(z[i-1], z[i-1]);
        return z;
    }();
    size_t n = chunks.size();
    unsigned depth = std::bit_width(limit - 1);
    if (!n) return zero[depth];
    for (unsigned d = 0; d < depth; ++d) {
        for (size_t i = 0; i < n; i += 2)
            chunks[i/2] = pair(chunks[i], i + 1 < n ? chunks[i+1] : zero[d]);
        n = (n + 1) / 2;
    }
    return chunks.front();
}

// Each successive subtree holds four times as many chunks.
static Hash progressive(std::span<Hash> chunks, size_t width = 1) {
    if (chunks.empty()) return {};
    auto n = std::min(width, chunks.size());
    return pair(tree(chunks.first(n), width), progressive(chunks.subspan(n), width * 4));
}

Hash root(const Type& t, const Value& v) {
    size_t count = v.children.size(), limit = t.kind == container ? count : t.limit;
    std::vector<Hash> chunks;
    if (packed(t)) {
        size_t bytes = v.bytes.size();
        if (t.kind == bitlist || t.kind == bits) {
            count = t.kind == bits ? t.limit : bit_length(v.bytes);
            bytes = (count + 7) / 8;
            limit = (limit + 255) / 256;
        } else if (t.kind == list_type || t.kind == vector) {
            auto width = field(t, 0).fixed;
            count = bytes / width;
            if (!t.progressive) limit = (limit * width + 31) / 32;
        } else limit = 1;
        chunks.resize((bytes + 31) / 32);
        for (size_t i = 0; i < bytes; i += 32)
            std::copy_n(v.bytes.data() + i, std::min<size_t>(bytes - i, 32), chunks[i/32].begin());
        if (t.kind == bitlist && count % 8) chunks.back()[(bytes - 1) % 32] &= (1u << (count % 8)) - 1;
    } else {
        chunks.reserve(count);
        for (size_t i = 0; i < count; ++i) chunks.push_back(root(field(t, i), v.children[i]));
    }
    auto h = t.progressive ? progressive(chunks) : tree(chunks, limit);
    if (t.kind != list_type && t.kind != bitlist && !(t.kind == container && t.progressive)) return h;
    Hash mix{};
    store_little_u64(mix.data(), t.kind == container ? (uint64_t{1} << count) - 1 : count);
    return pair(h, mix);
}
}
