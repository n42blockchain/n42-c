set(N42_EVMONE_SOURCE "" CACHE PATH "evmone v0.26.0 source tree")
set(N42_EVMONE_BUILD "" CACHE PATH "evmone static build tree")
if(NOT N42_EVMONE_SOURCE AND NOT N42_EVMONE_BUILD)
  return()
endif()
if(NOT N42_EVMONE_SOURCE OR NOT N42_EVMONE_BUILD)
  message(FATAL_ERROR "Set both N42_EVMONE_SOURCE and N42_EVMONE_BUILD")
endif()

# Use the standalone VM and precompiles with the existing blst target.
add_library(n42_precompiles STATIC IMPORTED)
set_target_properties(n42_precompiles PROPERTIES IMPORTED_LOCATION
  "${N42_EVMONE_BUILD}/lib/evmone_precompiles/libevmone_precompiles.a")
target_link_libraries(n42_precompiles INTERFACE blst)
add_library(n42_evmone INTERFACE)
target_compile_features(n42_evmone INTERFACE cxx_std_20)
target_include_directories(n42_evmone SYSTEM INTERFACE
  "${N42_EVMONE_SOURCE}/include" "${N42_EVMONE_SOURCE}/evmc/include")
target_link_libraries(n42_evmone INTERFACE
  "${N42_EVMONE_BUILD}/lib/libevmone.a"
  n42_precompiles)
if(BUILD_TESTING)
  add_executable(vm_test vm_test.cpp)
  target_link_libraries(vm_test PRIVATE n42_evmone)
  add_test(NAME vm_amsterdam COMMAND vm_test)
endif()
