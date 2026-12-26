# Include only for an opt-in execution-specs build.
FetchContent_Declare(nlohmann_json
  URL https://codeload.github.com/nlohmann/json/tar.gz/refs/tags/v3.12.0
  URL_HASH SHA256=4b92eb0c06d10683f7447ce9406cb97cd4b453be18d7279320f7b2f025c10187)
FetchContent_MakeAvailable(nlohmann_json)
add_executable(spec_test spec_test.cpp)
foreach(unit blob_schedule block_transition blockchaintest_loader blockchaintest_runner
             error_matching mpt mpt_hash rlp_encode statetest_export statetest_loader
             statetest_logs_hash statetest_runner test_report test_state utils)
  target_sources(spec_test PRIVATE "${N42_EVMONE_SOURCE}/test/utils/${unit}.cpp")
endforeach()
target_link_libraries(spec_test PRIVATE vm_fixtures profile1 n42_state nlohmann_json::nlohmann_json)
