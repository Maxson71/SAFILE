cmake_minimum_required(VERSION 3.16)
project(secure_crypto LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)

add_library(secure_crypto SHARED
    crypto_lib.cpp
)

target_link_libraries(secure_crypto PRIVATE OpenSSL::Crypto)

if(MSVC)
    target_compile_definitions(secure_crypto PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

set_target_properties(secure_crypto PROPERTIES
    OUTPUT_NAME "secure_crypto"
)

if(WIN32)
    set_target_properties(secure_crypto PROPERTIES PREFIX "")
endif()

foreach(CONFIG_TYPE Debug Release RelWithDebInfo MinSizeRel)
    string(TOUPPER "${CONFIG_TYPE}" CONFIG_TYPE_UPPER)
    set_target_properties(secure_crypto PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY_${CONFIG_TYPE_UPPER} "${CMAKE_BINARY_DIR}/${CONFIG_TYPE}"
        LIBRARY_OUTPUT_DIRECTORY_${CONFIG_TYPE_UPPER} "${CMAKE_BINARY_DIR}/${CONFIG_TYPE}"
        ARCHIVE_OUTPUT_DIRECTORY_${CONFIG_TYPE_UPPER} "${CMAKE_BINARY_DIR}/${CONFIG_TYPE}"
    )
endforeach()

set_target_properties(secure_crypto PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
)
