if ENABLE_HTTP

modules_splunk_indexer_discovery_tests_TESTS = \
  modules/splunk-indexer-discovery/tests/test_splunk_indexer_discovery_protocol \
  modules/splunk-indexer-discovery/tests/test_splunk_indexer_discovery_targets

check_PROGRAMS += ${modules_splunk_indexer_discovery_tests_TESTS}

modules_splunk_indexer_discovery_tests_test_splunk_indexer_discovery_protocol_CFLAGS = \
  $(TEST_CFLAGS) \
  -I$(top_srcdir)/modules/splunk-indexer-discovery
modules_splunk_indexer_discovery_tests_test_splunk_indexer_discovery_protocol_LDADD = \
  $(top_builddir)/modules/splunk-indexer-discovery/libsplunk_indexer_discovery_core.la \
  $(TEST_LDADD)

modules_splunk_indexer_discovery_tests_test_splunk_indexer_discovery_targets_CFLAGS = \
  $(TEST_CFLAGS) \
  -I$(top_srcdir)/modules/splunk-indexer-discovery
modules_splunk_indexer_discovery_tests_test_splunk_indexer_discovery_targets_LDADD = \
  $(top_builddir)/modules/splunk-indexer-discovery/libsplunk_indexer_discovery_core.la \
  $(TEST_LDADD)

endif

EXTRA_DIST += modules/splunk-indexer-discovery/tests/CMakeLists.txt
