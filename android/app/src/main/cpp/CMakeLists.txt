cmake_minimum_required(VERSION 3.22)
project(netauth C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

get_filename_component(SOURCE_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../src" ABSOLUTE)
set(CORE "${SOURCE_ROOT}/core")
file(GLOB CORE_SOURCES CONFIGURE_DEPENDS
    "${CORE}/crypto/*.c"
    "${CORE}/config/*.c"
    "${CORE}/protocol/*.c"
    "${CORE}/net/*.c"
    "${CORE}/session/*.c"
)

add_library(netauth SHARED
    platform_android.c
    netauth_jni.c
    ${CORE_SOURCES}
    "${CORE}/http/http_client.c"
    "${CORE}/log/log.c"
)
target_include_directories(netauth PRIVATE "${CORE}" "${SOURCE_ROOT}")
if(ANDROID)
    target_compile_definitions(netauth PRIVATE NA_PLATFORM_ANDROID=1)
endif()
target_compile_options(netauth PRIVATE -Wall -Wextra -Werror)
set_target_properties(netauth PROPERTIES C_VISIBILITY_PRESET hidden)
target_link_options(netauth PRIVATE -Wl,--no-undefined)
target_link_libraries(netauth PRIVATE log)
