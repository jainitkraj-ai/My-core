cmake_minimum_required(VERSION 3.22.1)
project(mycore_spl LANGUAGES CXX)
add_library(mycore_spl SHARED spl.cpp)
target_compile_features(mycore_spl PRIVATE cxx_std_17)
target_compile_options(mycore_spl PRIVATE -Wall -Wextra)

add_executable(mycore_qrtr_probe spl.cpp)
target_compile_definitions(mycore_qrtr_probe PRIVATE MYCORE_SHELL_PROBE=1)
target_compile_features(mycore_qrtr_probe PRIVATE cxx_std_17)
