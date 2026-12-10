# the cluster manager is queried with libcurl, built along with the http module

if (NOT ENABLE_CURL)
  return ()
endif ()

set(SPLUNK_INDEXER_DISCOVERY_CORE_SOURCES
    splunk-indexer-discovery-protocol.c
    splunk-indexer-discovery-protocol.h
    splunk-indexer-discovery-targets.c
    splunk-indexer-discovery-targets.h
)

add_module(
  TARGET splunk-indexer-discovery-core
  INCLUDES ${JSONC_INCLUDE_DIR}
  DEPENDS ${JSONC_LIBRARY}
  SOURCES ${SPLUNK_INDEXER_DISCOVERY_CORE_SOURCES}
  LIBRARY_TYPE STATIC # STATIC: built as part of the larger libsplunk-indexer-discovery module
)

target_include_directories(splunk-indexer-discovery-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

set(SPLUNK_INDEXER_DISCOVERY_SOURCES
    splunk-indexer-discovery.c
    splunk-indexer-discovery.h
    splunk-indexer-discovery-parser.c
    splunk-indexer-discovery-parser.h
    splunk-indexer-discovery-plugin.c
)

add_module(
  TARGET splunk-indexer-discovery
  GRAMMAR splunk-indexer-discovery-grammar
  INCLUDES ${PROJECT_SOURCE_DIR}
           ${Curl_INCLUDE_DIR}
  DEPENDS splunk-indexer-discovery-core
          ${Curl_LIBRARIES}
  SOURCES ${SPLUNK_INDEXER_DISCOVERY_SOURCES}
)

add_test_subdirectory(tests)
