cmake_minimum_required(VERSION 3.25)

include("${ASSAY_SDK}/src/cmake/idasdk_init.cmake")
project(Assay LANGUAGES CXX RC)
find_package(idasdk REQUIRED)

set(IDABIN "${CMAKE_BINARY_DIR}/out")
ida_add_plugin(assay SOURCES assay.cpp "${ASSAY_PAYLOAD}/bundle.rc")
target_include_directories(assay PRIVATE "${ASSAY_PAYLOAD}")
set_target_properties(assay PROPERTIES RUNTIME_OUTPUT_DIRECTORY_RELEASE "${IDABIN}/plugins")
