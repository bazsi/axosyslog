/*
 * Copyright (c) 2026 Balazs Scheidler <balazs.scheidler@axoflow.com>
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 * As an additional exemption you are allowed to compile & link against the
 * OpenSSL libraries as published by the OpenSSL project. See the file
 * COPYING for details.
 *
 */

#include "cfg-parser.h"

#include "splunk-indexer-discovery.h"
#include "splunk-indexer-discovery-grammar.h"

extern int splunk_indexer_discovery_debug;

int splunk_indexer_discovery_parse(CfgLexer *lexer, LogDriverPlugin **instance, gpointer arg);

static CfgLexerKeyword splunk_indexer_discovery_keywords[] =
{
  { "splunk_indexer_discovery", KW_SPLUNK_INDEXER_DISCOVERY },
  { "url",                      KW_URL },
  { "pass4symmkey",             KW_PASS4SYMMKEY },
  { "user",                     KW_USER },
  { "password",                 KW_PASSWORD },
  { "site",                     KW_SITE },
  { "guid",                     KW_GUID },
  { "timeout",                  KW_TIMEOUT },
  { "ca_file",                  KW_CA_FILE },
  { "ca_dir",                   KW_CA_DIR },
  { "peer_verify",              KW_PEER_VERIFY },
  { NULL }
};

CfgParser splunk_indexer_discovery_parser =
{
#if SYSLOG_NG_ENABLE_DEBUG
  .debug_flag = &splunk_indexer_discovery_debug,
#endif
  .name = "splunk_indexer_discovery",
  .keywords = splunk_indexer_discovery_keywords,
  .parse = (gint (*)(CfgLexer *, gpointer *, gpointer)) splunk_indexer_discovery_parse,
  .cleanup = (void (*)(gpointer)) log_driver_plugin_free,
};

CFG_PARSER_IMPLEMENT_LEXER_BINDING(splunk_indexer_discovery_, SPLUNK_INDEXER_DISCOVERY_, LogDriverPlugin **)
