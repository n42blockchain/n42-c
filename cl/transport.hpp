#pragma once
#include <string_view>

namespace n42::cl {
struct Choice;
void dial(std::string_view addr, Choice& store, bool follow);
}
