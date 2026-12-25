cmake_minimum_required(VERSION 3.24)
project(n42_c LANGUAGES C CXX ASM)
find_package(Boost CONFIG REQUIRED COMPONENTS json)
find_package(OpenSSL 3.2 REQUIRED COMPONENTS Crypto)
include(FetchContent)
FetchContent_Declare(blake3
  URL https://codeload.github.com/BLAKE3-team/BLAKE3/tar.gz/refs/tags/1.8.2
  URL_HASH SHA256=6b51aefe515969785da02e87befafc7fdc7a065cd3458cf1141f29267749e81f
  SOURCE_SUBDIR c)
FetchContent_Declare(blst
  URL https://codeload.github.com/supranational/blst/tar.gz/refs/tags/v0.3.16
  URL_HASH SHA256=e04805b7d6ef9e1d89b7f511a5b86136c57b455d97924d7324da2305a864673f)
FetchContent_Declare(secp256k1
  URL https://codeload.github.com/bitcoin-core/secp256k1/tar.gz/refs/tags/v0.8.0
  URL_HASH SHA256=eb52b0e9239dff7dc26be5f9623567141b8720ec47da29eb3c1e0a660d17c8bb)
set(SECP256K1_ENABLE_MODULE_RECOVERY ON)
set(SECP256K1_BUILD_BENCHMARK OFF)
set(SECP256K1_BUILD_TESTS OFF)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS OFF)
FetchContent_MakeAvailable(blake3 blst secp256k1)
add_library(blst STATIC ${blst_SOURCE_DIR}/src/server.c ${blst_SOURCE_DIR}/build/assembly.S)
target_include_directories(blst PUBLIC ${blst_SOURCE_DIR}/bindings)

add_library(profile1 profile1.cpp header.cpp codec.cpp genesis.cpp allocation.cpp state.cpp
                     block_zero.cpp json_input.cpp execution.cpp seal.cpp transaction.cpp trie.cpp gas.cpp inclusion.cpp)
target_compile_features(profile1 PUBLIC cxx_std_20)
target_link_libraries(profile1 PUBLIC Boost::json PRIVATE OpenSSL::Crypto BLAKE3::blake3 blst secp256k1)
add_executable(n42-c main.cpp)
target_link_libraries(n42-c PRIVATE profile1)

include(CTest)
include(cmake/evmone.cmake)
if(NOT BUILD_TESTING)
  return()
endif()

function(protocol_test name source)
  if(NOT TARGET ${source}_test)
    add_executable(${source}_test ${source}_test.cpp)
    target_link_libraries(${source}_test PRIVATE profile1)
  endif()
  add_test(NAME ${name} COMMAND ${source}_test ${ARGN})
endfunction()

protocol_test(rules profile)
protocol_test(codec codec)
set(vectors "${CMAKE_CURRENT_SOURCE_DIR}/../n42-ra/testdata")
set(roots "${CMAKE_CURRENT_SOURCE_DIR}/../N42-rs/crates/n42/h2-consensus/testdata/profile1/gov5/V2/roots.json")
if(EXISTS "${vectors}/profile-headers.txt")
  protocol_test(shared_views profile "${vectors}/profile-views.txt")
  protocol_test(shared_headers header "${vectors}/profile-headers.txt")
  protocol_test(config_digest genesis "${vectors}/genesis")
  protocol_test(allocation allocation "${vectors}")
  protocol_test(state state "${vectors}")
  protocol_test(transaction transaction "${vectors}/profile-transactions.txt" "${vectors}/execute-validity.txt")
  protocol_test(trie trie "${vectors}/profile-transactions.txt")
  protocol_test(gas gas "${vectors}/includability.json")
  protocol_test(inclusion inclusion "${vectors}/includability.json")
  protocol_test(replay replay "${vectors}/recorded")
  protocol_test(block_zero block_zero "${vectors}")
  protocol_test(json_input json_input "${vectors}/genesis")
  protocol_test(signatures seal "${vectors}/profile-headers.txt")
  add_test(NAME genesis_cli COMMAND n42-c genesis "${vectors}/recorded/contracts-genesis.json")
  set_tests_properties(genesis_cli PROPERTIES PASS_REGULAR_EXPRESSION
    "ef288c4db1bef6ad5cdc138c95e535dada84df37860c6476a2d2430fb3fb4dc7")
  if(EXISTS "${roots}")
    protocol_test(execution execution "${roots}" "${vectors}/profile-headers.txt")
  endif()
endif()
