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

#ifndef SPLUNK_INDEXER_DISCOVERY_TARGETS_H_INCLUDED
#define SPLUNK_INDEXER_DISCOVERY_TARGETS_H_INCLUDED

#include "splunk-indexer-discovery-protocol.h"

/*
 * The current set of indexers, and the assignment of the connections of a
 * destination to them.
 *
 * Connections are spread between the indexers in proportion to their
 * indexing disk space, using smooth weighted round-robin: each selection
 * goes to the indexer that is furthest behind its share of the
 * selections so far.  As the connections are rotated periodically, this
 * spreads both the connections and the time they spend on each indexer,
 * even with a single connection.  An indexer whose connection failed is
 * avoided for a while, unless all of them failed.
 *
 * Not thread safe, the caller serializes the calls.  Times are in
 * milliseconds, from any monotonic clock.
 */
typedef struct _SplunkIndexerTargets SplunkIndexerTargets;

SplunkIndexerTargets *splunk_indexer_targets_new(gint64 failure_timeout_ms);
void splunk_indexer_targets_free(SplunkIndexerTargets *self);

/* replaces the set of indexers with copies of the SplunkIndexerTarget elements */
void splunk_indexer_targets_update(SplunkIndexerTargets *self, GPtrArray *targets);
gboolean splunk_indexer_targets_is_empty(SplunkIndexerTargets *self);
guint splunk_indexer_targets_count(SplunkIndexerTargets *self);

/* chooses an indexer for a connection, NULL if there are none */
const SplunkIndexerTarget *splunk_indexer_targets_select(SplunkIndexerTargets *self, gint connection_index,
                                                         gint64 now);
void splunk_indexer_targets_connection_failed(SplunkIndexerTargets *self, gint connection_index, gint64 now);

#endif
