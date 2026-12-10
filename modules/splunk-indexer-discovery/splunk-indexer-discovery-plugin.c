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
#include "plugin.h"
#include "plugin-types.h"
#include "splunk-indexer-discovery-parser.h"

#include <curl/curl.h>

static Plugin splunk_indexer_discovery_plugins[] =
{
  {
    .type = LL_CONTEXT_INNER_DEST,
    .name = "splunk-indexer-discovery",
    .parser = &splunk_indexer_discovery_parser,
  },
};

gboolean
splunk_indexer_discovery_module_init(PluginContext *context, CfgArgs *args)
{
  /* in the main thread, before the discovery threads use libcurl */
  curl_global_init(CURL_GLOBAL_ALL);

  plugin_register(context, splunk_indexer_discovery_plugins, G_N_ELEMENTS(splunk_indexer_discovery_plugins));
  return TRUE;
}

const ModuleInfo splunk_indexer_discovery_module_info =
{
  .canonical_name = "splunk-indexer-discovery",
  .version = SYSLOG_NG_VERSION,
  .description = "Splunk indexer discovery: send to the indexers a Splunk cluster manager advertises",
  .core_revision = SYSLOG_NG_SOURCE_REVISION,
  .plugins = splunk_indexer_discovery_plugins,
  .plugins_len = G_N_ELEMENTS(splunk_indexer_discovery_plugins),
};
