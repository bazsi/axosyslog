if ENABLE_HTTP

noinst_LTLIBRARIES += modules/splunk-indexer-discovery/libsplunk_indexer_discovery_core.la

modules_splunk_indexer_discovery_libsplunk_indexer_discovery_core_la_SOURCES = \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-protocol.c \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-protocol.h \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-targets.c \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-targets.h

modules_splunk_indexer_discovery_libsplunk_indexer_discovery_core_la_CPPFLAGS = \
  $(AM_CPPFLAGS) \
  $(JSON_CFLAGS) \
  -I$(top_srcdir)/modules/splunk-indexer-discovery \
  -I$(top_builddir)/modules/splunk-indexer-discovery

modules_splunk_indexer_discovery_libsplunk_indexer_discovery_core_la_CFLAGS = $(AM_CFLAGS) $(MODULE_CFLAGS)
modules_splunk_indexer_discovery_libsplunk_indexer_discovery_core_la_LIBADD = $(MODULE_DEPS_LIBS) $(JSON_LIBS)
modules_splunk_indexer_discovery_libsplunk_indexer_discovery_core_la_LDFLAGS = $(MODULE_LDFLAGS)
EXTRA_modules_splunk_indexer_discovery_libsplunk_indexer_discovery_core_la_DEPENDENCIES = $(MODULE_DEPS_LIBS)

module_LTLIBRARIES += modules/splunk-indexer-discovery/libsplunk-indexer-discovery.la

modules_splunk_indexer_discovery_libsplunk_indexer_discovery_la_SOURCES = \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-grammar.y \
  modules/splunk-indexer-discovery/splunk-indexer-discovery.c \
  modules/splunk-indexer-discovery/splunk-indexer-discovery.h \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-parser.c \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-parser.h \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-plugin.c

modules_splunk_indexer_discovery_libsplunk_indexer_discovery_la_CPPFLAGS = \
  $(AM_CPPFLAGS) \
  $(LIBCURL_CFLAGS) \
  -I$(top_srcdir)/modules/splunk-indexer-discovery \
  -I$(top_builddir)/modules/splunk-indexer-discovery

modules_splunk_indexer_discovery_libsplunk_indexer_discovery_la_CFLAGS = $(AM_CFLAGS) $(MODULE_CFLAGS)
modules_splunk_indexer_discovery_libsplunk_indexer_discovery_la_LIBADD = \
  $(MODULE_DEPS_LIBS) $(LIBCURL_LIBS) $(JSON_LIBS) \
  $(top_builddir)/modules/splunk-indexer-discovery/libsplunk_indexer_discovery_core.la
modules_splunk_indexer_discovery_libsplunk_indexer_discovery_la_LDFLAGS = $(MODULE_LDFLAGS)
EXTRA_modules_splunk_indexer_discovery_libsplunk_indexer_discovery_la_DEPENDENCIES = \
  $(MODULE_DEPS_LIBS) \
  $(top_builddir)/modules/splunk-indexer-discovery/libsplunk_indexer_discovery_core.la

modules/splunk-indexer-discovery modules/splunk-indexer-discovery/ mod-splunk-indexer-discovery: \
  modules/splunk-indexer-discovery/libsplunk-indexer-discovery.la
else
modules/splunk-indexer-discovery modules/splunk-indexer-discovery/ mod-splunk-indexer-discovery:
endif

BUILT_SOURCES += \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-grammar.y \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-grammar.c \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-grammar.h

EXTRA_DIST += \
  modules/splunk-indexer-discovery/splunk-indexer-discovery-grammar.ym \
  modules/splunk-indexer-discovery/CMakeLists.txt

.PHONY: modules/splunk-indexer-discovery/ mod-splunk-indexer-discovery

include modules/splunk-indexer-discovery/tests/Makefile.am
