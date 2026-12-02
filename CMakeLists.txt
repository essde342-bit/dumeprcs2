cmake_minimum_required(VERSION 3.20)
project(cs2_offset_dumper LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(cs2_offset_dumper src/main.cpp)

if(MSVC)
    target_compile_options(cs2_offset_dumper PRIVATE /W4 /O2 /utf-8)
    target_compile_definitions(cs2_offset_dumper PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_link_options(cs2_offset_dumper PRIVATE /SUBSYSTEM:CONSOLE)
endif()

set_target_properties(cs2_offset_dumper PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    RUNTIME_OUTPUT_DIRECTORY_RELEASE ${CMAKE_BINARY_DIR}/bin/Release
    RUNTIME_OUTPUT_DIRECTORY_DEBUG ${CMAKE_BINARY_DIR}/bin/Debug
)
