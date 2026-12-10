get_filename_component(_libsshhs_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
set(libsshHS_VERSION "0.12.0-beta.3")
set(libsshHS_ABI_VERSION 1)
string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _libsshhs_arch)
if(NOT _libsshhs_arch MATCHES "^(amd64|x86_64|x64)$" OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_SYSTEM_NAME MATCHES "^(Windows|Linux)$")
  set(libsshHS_FOUND FALSE)
  set(libsshHS_NOT_FOUND_MESSAGE "This SDK contains native libraries for Linux x86-64 and Windows x64.")
  return()
endif()

foreach(_role IN ITEMS client server)
  if(NOT TARGET libsshHS::${_role})
    add_library(libsshHS::${_role} SHARED IMPORTED)
    set_target_properties(libsshHS::${_role} PROPERTIES
      INTERFACE_INCLUDE_DIRECTORIES "${_libsshhs_root}/include")
    if(WIN32)
      set_target_properties(libsshHS::${_role} PROPERTIES
        IMPORTED_IMPLIB "${_libsshhs_root}/windows-x64/lib/sshhs_${_role}.lib"
        IMPORTED_LOCATION "${_libsshhs_root}/windows-x64/bin/sshhs_${_role}.dll")
    else()
      set_target_properties(libsshHS::${_role} PROPERTIES
        IMPORTED_SONAME "libsshhs_${_role}.so.1"
        IMPORTED_LOCATION "${_libsshhs_root}/linux-x64/lib/libsshhs_${_role}.so.1")
    endif()
  endif()
  set(libsshHS_${_role}_FOUND TRUE)
endforeach()
foreach(_component IN LISTS libsshHS_FIND_COMPONENTS)
  if(libsshHS_FIND_REQUIRED_${_component} AND NOT libsshHS_${_component}_FOUND)
    set(libsshHS_FOUND FALSE)
    set(libsshHS_NOT_FOUND_MESSAGE "Unknown libsshHS component: ${_component}")
  endif()
endforeach()
unset(_libsshhs_root)
unset(_libsshhs_arch)
unset(_role)
unset(_component)
