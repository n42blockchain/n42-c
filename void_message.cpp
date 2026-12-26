#include "void_views.hpp"
#include <boost/endian/conversion.hpp>

namespace n42 {
using namespace codec;

// Inspect only the views. The normal decoder still checks the full message.
bool refuses_message(Bytes bare) {
    if (!void_views || bare.size() < 13) return false;
    auto refused = [](Bytes proof) {
        if (proof.size() < 8) return false;
        auto view = boost::endian::load_little_u64(proof.data());
        return void_views->contains(view) && void_views->refuse(view);
    };
    auto timeout = [&](Bytes tc) {
        if (tc.size() < 8) return false;
        tc = tc.subspan(8); // E11: only the highest QC counts, never the timeout's own view.
        Bytes signature, bitmap, high;
        return read_field(tc, signature) && read_field(tc, bitmap) && read_field(tc, high) && refused(high);
    };

    const auto kind = bare[0];
    if (!kind || kind > 7) return false;
    if (kind != 5 && kind != 6 && refused(bare.subspan(5))) return true;
    auto input = bare.subspan(13);
    Bytes field;
    if (!read_field(input, field)) return false;
    if (kind == 6) return timeout(field);
    if (kind == 5 && refused(field)) return true;
    if (kind == 1 || kind == 4 || kind == 7) {
        if (!read_field(input, field)) return false;
        if (refused(field)) return true;
        if (kind != 1) return false;
    }
    if (input.size() < 4) return false;
    input = input.subspan(4); // Signer.
    if (!read_field(input, field) || !read_field(input, field)) return false;
    return kind == 1 ? refused(field) : timeout(field);
}
}
