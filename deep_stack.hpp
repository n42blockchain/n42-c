#pragma once
#include <pthread.h>
#include <system_error>

namespace n42 {
// Runs a function to its end on a thread whose stack holds 1,024 nested calls of the EVM, which took up to 4 MiB.
// Other threads may have as little as 512 KiB, as on macOS. The function must not throw.
template<class F>
void on_deep_stack(F function) {
    pthread_attr_t attributes;
    pthread_t thread;
    if (const int error = pthread_attr_init(&attributes)) throw std::system_error(error, std::generic_category());
    int error = pthread_attr_setstacksize(&attributes, 64 << 20);
    if (!error) error = pthread_create(&thread, &attributes, [](void* f) -> void* { (*static_cast<F*>(f))(); return nullptr; }, &function);
    pthread_attr_destroy(&attributes);
    if (error) throw std::system_error(error, std::generic_category());
    pthread_join(thread, nullptr);
}
}
