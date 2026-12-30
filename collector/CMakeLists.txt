cmake_minimum_required(VERSION 3.20)
if(POLICY CMP0141)
    cmake_policy(SET CMP0141 NEW)
    set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "Embedded")
endif()
project(ards_windows_sensors LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Put compiled .exe directly alongside collector/ sources (or Release/ build dir)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_CURRENT_SOURCE_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${CMAKE_CURRENT_SOURCE_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_CURRENT_SOURCE_DIR}")

if(MSVC)
    add_compile_options(/W4 /WX /EHsc /permissive-)
else()
    add_compile_options(-Wall -Wextra -Werror)
endif()

# 1. Native Windows ETW File + Process Sensor
add_executable(etw_sensor etw_sensor.cpp)
target_link_libraries(etw_sensor PRIVATE advapi32 tdh)

# 2. Native Windows WinFsp Passthrough Pre-Write Sensor (optional if WinFsp SDK found)
set(WINFSP_ROOT "" CACHE PATH "Path to WinFsp installation directory")
if(NOT WINFSP_ROOT)
    foreach(_cand
        "$ENV{SYSTEMDRIVE}/Program Files (x86)/WinFsp"
        "$ENV{SYSTEMDRIVE}/Program Files/WinFsp"
        "C:/Program Files (x86)/WinFsp"
        "C:/Program Files/WinFsp"
    )
        if(EXISTS "${_cand}/inc/winfsp/winfsp.h")
            set(WINFSP_ROOT "${_cand}")
            break()
        endif()
    endforeach()
endif()

if(WINFSP_ROOT AND EXISTS "${WINFSP_ROOT}/inc/winfsp/winfsp.h")
    message(STATUS "WinFsp SDK detected at: ${WINFSP_ROOT}")
    add_executable(winfsp_sensor winfsp_sensor.cpp)
    target_include_directories(winfsp_sensor PRIVATE "${WINFSP_ROOT}/inc")
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(_winfsp_lib "${WINFSP_ROOT}/lib/winfsp-x64.lib")
    else()
        set(_winfsp_lib "${WINFSP_ROOT}/lib/winfsp-x86.lib")
    endif()
    target_link_libraries(winfsp_sensor PRIVATE "${_winfsp_lib}" delayimp)
    if(MSVC)
        # Delay-load winfsp-x64.dll so FspLoad() can locate it at runtime cleanly
        target_link_options(winfsp_sensor PRIVATE "/DELAYLOAD:winfsp-x64.dll")
    endif()
else()
    message(WARNING "WinFsp SDK not found; skipping winfsp_sensor target.")
endif()
