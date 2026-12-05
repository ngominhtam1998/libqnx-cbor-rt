cmake_minimum_required(VERSION 3.16)
project(libqnx_cbor_rt VERSION 1.0.0 LANGUAGES C)

option(QNX_CBOR_BUILD_SHARED "Build shared library libqnx-cbor-rt.so" ON)
option(QNX_CBOR_BUILD_STATIC "Build static library libqnx-cbor-rt.a" ON)
option(QNX_CBOR_BUILD_BENCH  "Build native conformance & benchmark CLI" ON)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(QNX_CBOR_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../c")

set(QNX_CBOR_HEADERS
    "${QNX_CBOR_ROOT}/include/qnx_cbor_rt.h"
    "${QNX_CBOR_ROOT}/include/qnx_cose_mac0.h"
    "${QNX_CBOR_ROOT}/include/qnx_ipc_bridge.h"
)

set(QNX_CBOR_SOURCES
    "${QNX_CBOR_ROOT}/src/qnx_cbor_enc.c"
    "${QNX_CBOR_ROOT}/src/qnx_cbor_dec.c"
    "${QNX_CBOR_ROOT}/src/qnx_cose_mac0.c"
    "${QNX_CBOR_ROOT}/src/qnx_ipc_bridge.c"
)

function(qnx_cbor_apply_flags tgt)
    target_include_directories(${tgt}
        PUBLIC
            $<BUILD_INTERFACE:${QNX_CBOR_ROOT}/include>
            $<INSTALL_INTERFACE:include/qnx-cbor-rt>
    )
    if(MSVC)
        target_compile_options(${tgt} PRIVATE /W4 /WX /O2)
    else()
        target_compile_options(${tgt} PRIVATE -Wall -Wextra -Werror -Wpedantic -O2)
    endif()
    if(QNX)
        target_compile_definitions(${tgt} PUBLIC QNX_CBOR_HAS_NEUTRINO_IPC=1)
    endif()
endfunction()

if(QNX_CBOR_BUILD_STATIC)
    add_library(qnx-cbor-rt STATIC ${QNX_CBOR_SOURCES})
    set_target_properties(qnx-cbor-rt PROPERTIES
        OUTPUT_NAME "qnx-cbor-rt"
        PUBLIC_HEADER "${QNX_CBOR_HEADERS}"
    )
    qnx_cbor_apply_flags(qnx-cbor-rt)
endif()

if(QNX_CBOR_BUILD_SHARED)
    add_library(qnx-cbor-rt-shared SHARED ${QNX_CBOR_SOURCES})
    set_target_properties(qnx-cbor-rt-shared PROPERTIES
        OUTPUT_NAME "qnx-cbor-rt"
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
        PUBLIC_HEADER "${QNX_CBOR_HEADERS}"
    )
    qnx_cbor_apply_flags(qnx-cbor-rt-shared)
endif()

if(QNX_CBOR_BUILD_BENCH)
    add_executable(qnx-cbor-cli-bench "${QNX_CBOR_ROOT}/src/cbor_cli_bench.c")
    if(QNX_CBOR_BUILD_STATIC)
        target_link_libraries(qnx-cbor-cli-bench PRIVATE qnx-cbor-rt)
    else()
        target_link_libraries(qnx-cbor-cli-bench PRIVATE qnx-cbor-rt-shared)
    endif()
    qnx_cbor_apply_flags(qnx-cbor-cli-bench)
endif()

include(GNUInstallDirs)

set(PREFIX "${CMAKE_INSTALL_PREFIX}")
set(LIBDIR "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
set(INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}/qnx-cbor-rt")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/libqnx-cbor-rt.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/libqnx-cbor-rt.pc"
    @ONLY
)

if(QNX_CBOR_BUILD_STATIC)
    install(TARGETS qnx-cbor-rt
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        PUBLIC_HEADER DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/qnx-cbor-rt"
    )
endif()

if(QNX_CBOR_BUILD_SHARED)
    install(TARGETS qnx-cbor-rt-shared
        LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
        PUBLIC_HEADER DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/qnx-cbor-rt"
    )
endif()

if(QNX_CBOR_BUILD_BENCH)
    install(TARGETS qnx-cbor-cli-bench
        RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
    )
endif()

install(FILES "${CMAKE_CURRENT_BINARY_DIR}/libqnx-cbor-rt.pc"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)
