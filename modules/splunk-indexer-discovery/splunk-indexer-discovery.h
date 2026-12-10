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

#ifndef SPLUNK_INDEXER_DISCOVERY_H_INCLUDED
#define SPLUNK_INDEXER_DISCOVERY_H_INCLUDED

#include "driver.h"

typedef struct _SplunkIndexerDiscovery SplunkIndexerDiscovery;

SplunkIndexerDiscovery *splunk_indexer_discovery_new(void);

void splunk_indexer_discovery_set_url(SplunkIndexerDiscovery *self, const gchar *url);
void splunk_indexer_discovery_set_pass4symmkey(SplunkIndexerDiscovery *self, const gchar *pass4symmkey);
void splunk_indexer_discovery_set_user(SplunkIndexerDiscovery *self, const gchar *user);
void splunk_indexer_discovery_set_password(SplunkIndexerDiscovery *self, const gchar *password);
void splunk_indexer_discovery_set_site(SplunkIndexerDiscovery *self, const gchar *site);
void splunk_indexer_discovery_set_guid(SplunkIndexerDiscovery *self, const gchar *guid);
void splunk_indexer_discovery_set_timeout(SplunkIndexerDiscovery *self, gint timeout);
void splunk_indexer_discovery_set_ca_file(SplunkIndexerDiscovery *self, const gchar *ca_file);
void splunk_indexer_discovery_set_ca_dir(SplunkIndexerDiscovery *self, const gchar *ca_dir);
void splunk_indexer_discovery_set_peer_verify(SplunkIndexerDiscovery *self, gboolean peer_verify);

#endif
