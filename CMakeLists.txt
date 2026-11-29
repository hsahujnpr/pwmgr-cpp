cmake_minimum_required(VERSION 3.16)
project(pwmgr_cpp VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(nlohmann_json 3.2.0 REQUIRED)

add_executable(pwmgr-cpp src/main.cpp)
target_link_libraries(pwmgr-cpp PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json)
target_compile_options(pwmgr-cpp PRIVATE -Wall -Wextra -Wpedantic)
