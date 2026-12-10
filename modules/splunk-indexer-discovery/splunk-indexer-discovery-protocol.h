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

#ifndef SPLUNK_INDEXER_DISCOVERY_PROTOCOL_H_INCLUDED
#define SPLUNK_INDEXER_DISCOVERY_PROTOCOL_H_INCLUDED

#include "syslog-ng.h"

/*
 * The client side of Splunk indexer discovery: the signed request a
 * forwarder sends to the indexer cluster manager, and the parsing of its
 * reply.  None of these functions do I/O.
 */

#define SPLUNK_INDEXER_DISCOVERY_METHOD "POST"
#define SPLUNK_INDEXER_DISCOVERY_PATH "/services/indexer_discovery"
#define SPLUNK_INDEXER_DISCOVERY_CONTENT_TYPE "application/x-www-form-urlencoded; charset=UTF-8"

#define SPLUNK_INDEXER_DISCOVERY_SIGNING_KEY_LEN 88
#define SPLUNK_INDEXER_DISCOVERY_NONCE_LEN 32

typedef struct _SplunkIndexerTarget
{
  gchar *host;
  gint port;
  gboolean ssl;
  gint64 indexing_disk_space;
} SplunkIndexerTarget;

typedef struct _SplunkIndexerDiscoveryReply
{
  /* SplunkIndexerTarget elements */
  GPtrArray *targets;
  GPtrArray *failover_targets;
  gint64 heartbeat_period_ms;
} SplunkIndexerDiscoveryReply;

SplunkIndexerTarget *splunk_indexer_target_new(const gchar *host, gint port, gboolean ssl, gint64 indexing_disk_space);
SplunkIndexerTarget *splunk_indexer_target_clone(const SplunkIndexerTarget *other);
gboolean splunk_indexer_target_equals(const SplunkIndexerTarget *a, const SplunkIndexerTarget *b);
void splunk_indexer_target_free(SplunkIndexerTarget *self);
gchar *splunk_indexer_target_format(const SplunkIndexerTarget *self);

/* the signing key: base64 of PBKDF2-HMAC-SHA512(secret, empty salt, 100000 rounds, 64 bytes) */
gchar *splunk_indexer_discovery_derive_signing_key(const gchar *secret, gsize secret_len);

/* 16 random bytes in lower case hex */
gchar *splunk_indexer_discovery_generate_nonce(void);

gchar *splunk_indexer_discovery_format_body(const gchar *site, const gchar *guid);

/* the value of the x-splunk-digest header: "v2," + base64 HMAC-SHA512 */
gchar *splunk_indexer_discovery_sign(const gchar *signing_key,
                                     const gchar *nonce, const gchar *timestamp,
                                     const gchar *method, const gchar *path,
                                     const gchar *body, gsize body_len);

SplunkIndexerDiscoveryReply *splunk_indexer_discovery_reply_parse(const gchar *json, gssize json_len, GError **error);
void splunk_indexer_discovery_reply_free(SplunkIndexerDiscoveryReply *self);

/* the message of an XML error reply, e.g. "call not properly authenticated" */
gchar *splunk_indexer_discovery_extract_error_message(const gchar *body, gsize body_len);

#define SPLUNK_INDEXER_DISCOVERY_ERROR splunk_indexer_discovery_error_quark()
GQuark splunk_indexer_discovery_error_quark(void);

enum SplunkIndexerDiscoveryError
{
  SPLUNK_INDEXER_DISCOVERY_ERROR_INVALID_REPLY,
};

#endif
