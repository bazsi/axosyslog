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

#include "splunk-indexer-discovery-targets.h"

typedef struct _TargetEntry
{
  SplunkIndexerTarget *target;
  gdouble weight;
  /* number of connections using this target */
  gint connections;
  gint64 failed_until;
} TargetEntry;

struct _SplunkIndexerTargets
{
  gint64 failure_timeout;
  /* TargetEntry elements */
  GArray *entries;
  /* connection index -> SplunkIndexerTarget, the target the connection was assigned to */
  GHashTable *assignments;
  /* rotates between equally good targets */
  guint next_start;
};

static void
_entry_clear(TargetEntry *entry)
{
  splunk_indexer_target_free(entry->target);
}

static TargetEntry *
_lookup_entry(SplunkIndexerTargets *self, const SplunkIndexerTarget *target)
{
  for (guint i = 0; i < self->entries->len; i++)
    {
      TargetEntry *entry = &g_array_index(self->entries, TargetEntry, i);
      if (splunk_indexer_target_equals(entry->target, target))
        return entry;
    }
  return NULL;
}

static TargetEntry *
_lookup_assigned_entry(SplunkIndexerTargets *self, gint connection_index)
{
  SplunkIndexerTarget *assigned = g_hash_table_lookup(self->assignments, GINT_TO_POINTER(connection_index));

  if (!assigned)
    return NULL;
  return _lookup_entry(self, assigned);
}

/* weights are relative to the largest disk, if any of them is unknown, all targets are equal */
static void
_calculate_weights(SplunkIndexerTargets *self)
{
  gint64 max_disk_space = 0;
  gboolean all_known = TRUE;

  for (guint i = 0; i < self->entries->len; i++)
    {
      TargetEntry *entry = &g_array_index(self->entries, TargetEntry, i);
      if (entry->target->indexing_disk_space <= 0)
        all_known = FALSE;
      max_disk_space = MAX(max_disk_space, entry->target->indexing_disk_space);
    }

  for (guint i = 0; i < self->entries->len; i++)
    {
      TargetEntry *entry = &g_array_index(self->entries, TargetEntry, i);
      if (all_known)
        entry->weight = (gdouble) entry->target->indexing_disk_space / (gdouble) max_disk_space;
      else
        entry->weight = 1.0;
    }
}

static void
_count_connections(SplunkIndexerTargets *self)
{
  GHashTableIter iter;
  gpointer value;

  g_hash_table_iter_init(&iter, self->assignments);
  while (g_hash_table_iter_next(&iter, NULL, &value))
    {
      TargetEntry *entry = _lookup_entry(self, (SplunkIndexerTarget *) value);
      if (entry)
        entry->connections++;
    }
}

void
splunk_indexer_targets_update(SplunkIndexerTargets *self, GPtrArray *targets)
{
  GArray *entries = g_array_sized_new(FALSE, TRUE, sizeof(TargetEntry), targets->len);
  g_array_set_clear_func(entries, (GDestroyNotify) _entry_clear);

  for (guint i = 0; i < targets->len; i++)
    {
      const SplunkIndexerTarget *target = g_ptr_array_index(targets, i);
      TargetEntry entry = { .target = splunk_indexer_target_clone(target) };

      /* keep avoiding the targets that failed recently */
      TargetEntry *old_entry = _lookup_entry(self, target);
      if (old_entry)
        entry.failed_until = old_entry->failed_until;

      g_array_append_val(entries, entry);
    }

  g_array_unref(self->entries);
  self->entries = entries;
  if (self->next_start >= entries->len)
    self->next_start = 0;

  _calculate_weights(self);
  _count_connections(self);
}

gboolean
splunk_indexer_targets_is_empty(SplunkIndexerTargets *self)
{
  return self->entries->len == 0;
}

guint
splunk_indexer_targets_count(SplunkIndexerTargets *self)
{
  return self->entries->len;
}

static gboolean
_has_available_entry(SplunkIndexerTargets *self, gint64 now)
{
  for (guint i = 0; i < self->entries->len; i++)
    {
      TargetEntry *entry = &g_array_index(self->entries, TargetEntry, i);
      if (entry->failed_until <= now)
        return TRUE;
    }
  return FALSE;
}

static void
_release_connection(SplunkIndexerTargets *self, gint connection_index)
{
  TargetEntry *entry = _lookup_assigned_entry(self, connection_index);

  if (entry)
    entry->connections--;
  g_hash_table_remove(self->assignments, GINT_TO_POINTER(connection_index));
}

const SplunkIndexerTarget *
splunk_indexer_targets_select(SplunkIndexerTargets *self, gint connection_index, gint64 now)
{
  _release_connection(self, connection_index);

  if (self->entries->len == 0)
    return NULL;

  /* if all of them failed, it is still better to try one of them */
  gboolean skip_failed = _has_available_entry(self, now);
  TargetEntry *best = NULL;
  guint best_index = 0;
  gdouble best_load = 0;

  for (guint n = 0; n < self->entries->len; n++)
    {
      guint i = (self->next_start + n) % self->entries->len;
      TargetEntry *entry = &g_array_index(self->entries, TargetEntry, i);

      if (skip_failed && entry->failed_until > now)
        continue;

      /* the load of the target if this connection was added to it */
      gdouble load = (entry->connections + 1) / entry->weight;
      if (!best || load < best_load)
        {
          best = entry;
          best_index = i;
          best_load = load;
        }
    }

  self->next_start = (best_index + 1) % self->entries->len;
  best->connections++;
  g_hash_table_insert(self->assignments, GINT_TO_POINTER(connection_index), splunk_indexer_target_clone(best->target));
  return best->target;
}

void
splunk_indexer_targets_connection_failed(SplunkIndexerTargets *self, gint connection_index, gint64 now)
{
  TargetEntry *entry = _lookup_assigned_entry(self, connection_index);

  if (entry)
    entry->failed_until = now + self->failure_timeout;
}

SplunkIndexerTargets *
splunk_indexer_targets_new(gint64 failure_timeout_ms)
{
  SplunkIndexerTargets *self = g_new0(SplunkIndexerTargets, 1);

  self->failure_timeout = failure_timeout_ms;
  self->entries = g_array_new(FALSE, TRUE, sizeof(TargetEntry));
  g_array_set_clear_func(self->entries, (GDestroyNotify) _entry_clear);
  self->assignments = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL,
                                            (GDestroyNotify) splunk_indexer_target_free);
  return self;
}

void
splunk_indexer_targets_free(SplunkIndexerTargets *self)
{
  if (!self)
    return;

  g_array_unref(self->entries);
  g_hash_table_unref(self->assignments);
  g_free(self);
}
