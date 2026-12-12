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

#include <criterion/criterion.h>

#include "splunk-indexer-discovery-targets.h"

#include <string.h>

#define FAILURE_TIMEOUT 60000

static SplunkIndexerTargets *targets;

static void
_update(gint n, ...)
{
  GPtrArray *array = g_ptr_array_new_with_free_func((GDestroyNotify) splunk_indexer_target_free);
  va_list va;

  va_start(va, n);
  for (gint i = 0; i < n; i++)
    {
      const gchar *host = va_arg(va, const gchar *);
      gint64 disk_space = va_arg(va, gint64);
      g_ptr_array_add(array, splunk_indexer_target_new(host, 9997, FALSE, disk_space));
    }
  va_end(va);

  splunk_indexer_targets_update(targets, array);
  g_ptr_array_unref(array);
}

static const gchar *
_select(gint connection_index, gint64 now)
{
  const SplunkIndexerTarget *target = splunk_indexer_targets_select(targets, connection_index, now);
  return target ? target->host : NULL;
}

static gint
_count(const gchar **selected, gint n, const gchar *host)
{
  gint count = 0;
  for (gint i = 0; i < n; i++)
    count += (g_strcmp0(selected[i], host) == 0);
  return count;
}

static void
setup(void)
{
  targets = splunk_indexer_targets_new(FAILURE_TIMEOUT);
}

static void
teardown(void)
{
  splunk_indexer_targets_free(targets);
}

TestSuite(splunk_indexer_discovery_targets, .init = setup, .fini = teardown);

Test(splunk_indexer_discovery_targets, test_empty)
{
  cr_assert(splunk_indexer_targets_is_empty(targets));
  cr_assert_null(_select(0, 0));
  splunk_indexer_targets_connection_failed(targets, 0, 0);
}

Test(splunk_indexer_discovery_targets, test_connections_are_spread_evenly)
{
  const gchar *selected[4];

  _update(2, "a", (gint64) 100, "b", (gint64) 100);
  for (gint i = 0; i < 4; i++)
    selected[i] = _select(i, 0);

  cr_assert_eq(_count(selected, 4, "a"), 2);
  cr_assert_eq(_count(selected, 4, "b"), 2);
}

Test(splunk_indexer_discovery_targets, test_reconnect_rotates)
{
  _update(3, "a", (gint64) 0, "b", (gint64) 0, "c", (gint64) 0);

  /* a single connection moves on to the next indexer on every reconnect */
  cr_assert_str_eq(_select(0, 0), "a");
  cr_assert_str_eq(_select(0, 0), "b");
  cr_assert_str_eq(_select(0, 0), "c");
  cr_assert_str_eq(_select(0, 0), "a");
}

Test(splunk_indexer_discovery_targets, test_reconnects_of_a_single_connection_follow_the_weights)
{
  const gchar *selected[30];

  /* rotating a single connection spreads its time in proportion to the
   * disk space, it does not stick to the largest indexer */
  _update(2, "big", (gint64) 2000, "small", (gint64) 1000);
  for (gint i = 0; i < 30; i++)
    selected[i] = _select(0, 0);

  cr_assert_eq(_count(selected, 30, "big"), 20);
  cr_assert_eq(_count(selected, 30, "small"), 10);
}

Test(splunk_indexer_discovery_targets, test_selections_are_interleaved)
{
  _update(2, "big", (gint64) 2000, "small", (gint64) 1000);

  /* the smaller indexer is not left waiting until the bigger one had its share */
  cr_assert_str_eq(_select(0, 0), "big");
  cr_assert_str_eq(_select(0, 0), "small");
  cr_assert_str_eq(_select(0, 0), "big");
}

Test(splunk_indexer_discovery_targets, test_weighted_by_disk_space)
{
  const gchar *selected[6];

  _update(2, "big", (gint64) 2000, "small", (gint64) 1000);
  for (gint i = 0; i < 6; i++)
    selected[i] = _select(i, 0);

  cr_assert_eq(_count(selected, 6, "big"), 4);
  cr_assert_eq(_count(selected, 6, "small"), 2);
}

Test(splunk_indexer_discovery_targets, test_unknown_disk_space_means_equal_weights)
{
  const gchar *selected[4];

  _update(2, "a", (gint64) 2000, "b", (gint64) 0);
  for (gint i = 0; i < 4; i++)
    selected[i] = _select(i, 0);

  cr_assert_eq(_count(selected, 4, "a"), 2);
  cr_assert_eq(_count(selected, 4, "b"), 2);
}

Test(splunk_indexer_discovery_targets, test_failed_target_is_avoided_for_a_while)
{
  _update(2, "a", (gint64) 100, "b", (gint64) 100);

  cr_assert_str_eq(_select(0, 0), "a");
  cr_assert_str_eq(_select(1, 0), "b");

  splunk_indexer_targets_connection_failed(targets, 0, 1000);

  /* both reconnecting connections go to b, while a is avoided */
  cr_assert_str_eq(_select(0, 1000), "b");
  cr_assert_str_eq(_select(0, 2000), "b");

  /* after the timeout a is used again, it is behind its share */
  cr_assert_str_eq(_select(0, 1000 + FAILURE_TIMEOUT), "a");
}

Test(splunk_indexer_discovery_targets, test_all_failed_still_selects)
{
  _update(1, "a", (gint64) 100);

  cr_assert_str_eq(_select(0, 0), "a");
  splunk_indexer_targets_connection_failed(targets, 0, 0);
  cr_assert_str_eq(_select(0, 1), "a");
}

Test(splunk_indexer_discovery_targets, test_update_keeps_failures_and_assignments)
{
  const gchar *selected[4];

  _update(2, "a", (gint64) 100, "b", (gint64) 100);

  cr_assert_str_eq(_select(0, 0), "a");
  cr_assert_str_eq(_select(1, 0), "b");
  splunk_indexer_targets_connection_failed(targets, 1, 0);

  /* b is still failed after the update, the new indexer c takes its share */
  _update(3, "a", (gint64) 100, "b", (gint64) 100, "c", (gint64) 100);
  cr_assert_eq(splunk_indexer_targets_count(targets), 3);
  for (gint i = 0; i < 4; i++)
    selected[i] = _select(2, 1);
  cr_assert_eq(_count(selected, 4, "a"), 2);
  cr_assert_eq(_count(selected, 4, "c"), 2);

  /* a target that disappears is not selected anymore */
  _update(1, "c", (gint64) 100);
  cr_assert_str_eq(_select(0, 2), "c");
  cr_assert_str_eq(_select(1, 2), "c");
}
