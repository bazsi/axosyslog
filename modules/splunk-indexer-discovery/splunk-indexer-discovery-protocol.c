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

#include "splunk-indexer-discovery-protocol.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <json.h>
#include <string.h>
#include <stdlib.h>

#define PBKDF2_ITERATIONS 100000
#define PBKDF2_KEY_LEN 64
#define NONCE_BYTES 16

G_DEFINE_QUARK(splunk-indexer-discovery-error-quark, splunk_indexer_discovery_error)

SplunkIndexerTarget *
splunk_indexer_target_new(const gchar *host, gint port, gboolean ssl, gint64 indexing_disk_space)
{
  SplunkIndexerTarget *self = g_new0(SplunkIndexerTarget, 1);

  self->host = g_strdup(host);
  self->port = port;
  self->ssl = ssl;
  self->indexing_disk_space = indexing_disk_space;
  return self;
}

SplunkIndexerTarget *
splunk_indexer_target_clone(const SplunkIndexerTarget *other)
{
  return splunk_indexer_target_new(other->host, other->port, other->ssl, other->indexing_disk_space);
}

/* the same receiver, regardless of the other attributes */
gboolean
splunk_indexer_target_equals(const SplunkIndexerTarget *a, const SplunkIndexerTarget *b)
{
  return a->port == b->port && strcmp(a->host, b->host) == 0;
}

void
splunk_indexer_target_free(SplunkIndexerTarget *self)
{
  if (!self)
    return;

  g_free(self->host);
  g_free(self);
}

gchar *
splunk_indexer_target_format(const SplunkIndexerTarget *self)
{
  if (strchr(self->host, ':'))
    return g_strdup_printf("[%s]:%d", self->host, self->port);
  return g_strdup_printf("%s:%d", self->host, self->port);
}

gchar *
splunk_indexer_discovery_derive_signing_key(const gchar *secret, gsize secret_len)
{
  guchar derived[PBKDF2_KEY_LEN];

  if (!PKCS5_PBKDF2_HMAC(secret, secret_len, (const guchar *) "", 0, PBKDF2_ITERATIONS, EVP_sha512(),
                         sizeof(derived), derived))
    return NULL;

  /* the key is the base64 text, not the raw bytes */
  gchar *key = g_base64_encode(derived, sizeof(derived));
  OPENSSL_cleanse(derived, sizeof(derived));
  return key;
}

gchar *
splunk_indexer_discovery_generate_nonce(void)
{
  guchar random_bytes[NONCE_BYTES];

  if (RAND_bytes(random_bytes, sizeof(random_bytes)) != 1)
    return NULL;

  GString *nonce = g_string_sized_new(SPLUNK_INDEXER_DISCOVERY_NONCE_LEN);
  for (gsize i = 0; i < sizeof(random_bytes); i++)
    g_string_append_printf(nonce, "%02x", random_bytes[i]);
  return g_string_free(nonce, FALSE);
}

gchar *
splunk_indexer_discovery_format_body(const gchar *site, const gchar *guid)
{
  gchar *escaped_site = g_uri_escape_string(site, NULL, FALSE);
  gchar *escaped_guid = g_uri_escape_string(guid, NULL, FALSE);
  gchar *body = g_strdup_printf("site=%s&guid=%s&failover=true", escaped_site, escaped_guid);

  g_free(escaped_site);
  g_free(escaped_guid);
  return body;
}

gchar *
splunk_indexer_discovery_sign(const gchar *signing_key,
                              const gchar *nonce, const gchar *timestamp,
                              const gchar *method, const gchar *path,
                              const gchar *body, gsize body_len)
{
  /* nonce \0 timestamp \0 method \0 path \0 body */
  GString *message = g_string_new(nonce);
  g_string_append_c(message, '\0');
  g_string_append(message, timestamp);
  g_string_append_c(message, '\0');
  g_string_append(message, method);
  g_string_append_c(message, '\0');
  g_string_append(message, path);
  g_string_append_c(message, '\0');
  g_string_append_len(message, body, body_len);

  guchar digest[EVP_MAX_MD_SIZE];
  guint digest_len = 0;
  gboolean success = HMAC(EVP_sha512(), signing_key, strlen(signing_key),
                          (const guchar *) message->str, message->len, digest, &digest_len) != NULL;
  g_string_free(message, TRUE);

  if (!success)
    return NULL;

  gchar *encoded = g_base64_encode(digest, digest_len);
  gchar *result = g_strconcat("v2,", encoded, NULL);
  g_free(encoded);
  return result;
}

static gboolean
_parse_hostport(const gchar *hostport, gchar **host, gint *port)
{
  const gchar *colon = strrchr(hostport, ':');
  if (!colon || colon == hostport || colon[1] == '\0')
    return FALSE;

  gchar *end = NULL;
  glong port_value = strtol(colon + 1, &end, 10);
  if (*end != '\0' || port_value <= 0 || port_value > 65535)
    return FALSE;

  const gchar *host_start = hostport;
  const gchar *host_end = colon;
  if (*host_start == '[')
    {
      if (host_end[-1] != ']')
        return FALSE;
      host_start++;
      host_end--;
    }

  if (host_end <= host_start)
    return FALSE;

  *host = g_strndup(host_start, host_end - host_start);
  *port = (gint) port_value;
  return TRUE;
}

static gboolean
_parse_targets(struct json_object *jso, const gchar *name, GPtrArray *targets, GError **error)
{
  struct json_object *array;

  /* a missing array is the same as an empty one */
  if (!json_object_object_get_ex(jso, name, &array) || json_object_is_type(array, json_type_null))
    return TRUE;

  if (!json_object_is_type(array, json_type_array))
    {
      g_set_error(error, SPLUNK_INDEXER_DISCOVERY_ERROR, SPLUNK_INDEXER_DISCOVERY_ERROR_INVALID_REPLY,
                  "%s is not an array", name);
      return FALSE;
    }

  for (gsize i = 0; i < json_object_array_length(array); i++)
    {
      struct json_object *element = json_object_array_get_idx(array, i);
      struct json_object *field;

      if (!json_object_is_type(element, json_type_object) ||
          !json_object_object_get_ex(element, "hostport", &field) ||
          !json_object_is_type(field, json_type_string))
        {
          g_set_error(error, SPLUNK_INDEXER_DISCOVERY_ERROR, SPLUNK_INDEXER_DISCOVERY_ERROR_INVALID_REPLY,
                      "%s[%" G_GSIZE_FORMAT "] has no hostport", name, i);
          return FALSE;
        }

      const gchar *hostport = json_object_get_string(field);
      gchar *host;
      gint port;
      if (!_parse_hostport(hostport, &host, &port))
        {
          g_set_error(error, SPLUNK_INDEXER_DISCOVERY_ERROR, SPLUNK_INDEXER_DISCOVERY_ERROR_INVALID_REPLY,
                      "%s[%" G_GSIZE_FORMAT "] has an invalid hostport: %s", name, i, hostport);
          return FALSE;
        }

      gboolean ssl = FALSE;
      if (json_object_object_get_ex(element, "ssl", &field))
        ssl = json_object_get_boolean(field);

      gint64 disk_space = 0;
      if (json_object_object_get_ex(element, "indexing_disk_space", &field))
        disk_space = json_object_get_int64(field);

      g_ptr_array_add(targets, splunk_indexer_target_new(host, port, ssl, MAX(disk_space, 0)));
      g_free(host);
    }
  return TRUE;
}

SplunkIndexerDiscoveryReply *
splunk_indexer_discovery_reply_parse(const gchar *json, gssize json_len, GError **error)
{
  if (json_len < 0)
    json_len = strlen(json);

  struct json_tokener *tokener = json_tokener_new();
  struct json_object *jso = json_tokener_parse_ex(tokener, json, json_len);
  enum json_tokener_error tokener_error = json_tokener_get_error(tokener);
  json_tokener_free(tokener);

  if (!jso || tokener_error != json_tokener_success)
    {
      g_set_error(error, SPLUNK_INDEXER_DISCOVERY_ERROR, SPLUNK_INDEXER_DISCOVERY_ERROR_INVALID_REPLY,
                  "invalid JSON: %s", json_tokener_error_desc(tokener_error));
      json_object_put(jso);
      return NULL;
    }

  if (!json_object_is_type(jso, json_type_object))
    {
      g_set_error(error, SPLUNK_INDEXER_DISCOVERY_ERROR, SPLUNK_INDEXER_DISCOVERY_ERROR_INVALID_REPLY,
                  "the reply is not a JSON object");
      json_object_put(jso);
      return NULL;
    }

  SplunkIndexerDiscoveryReply *self = g_new0(SplunkIndexerDiscoveryReply, 1);
  self->targets = g_ptr_array_new_with_free_func((GDestroyNotify) splunk_indexer_target_free);
  self->failover_targets = g_ptr_array_new_with_free_func((GDestroyNotify) splunk_indexer_target_free);

  struct json_object *field;
  if (!json_object_object_get_ex(jso, "targets", &field))
    {
      g_set_error(error, SPLUNK_INDEXER_DISCOVERY_ERROR, SPLUNK_INDEXER_DISCOVERY_ERROR_INVALID_REPLY,
                  "targets is missing");
      goto error;
    }

  if (!_parse_targets(jso, "targets", self->targets, error) ||
      !_parse_targets(jso, "failover_targets", self->failover_targets, error))
    goto error;

  if (json_object_object_get_ex(jso, "heartbeat_period_ms", &field) &&
      (json_object_is_type(field, json_type_int) || json_object_is_type(field, json_type_double)))
    self->heartbeat_period_ms = json_object_get_int64(field);

  json_object_put(jso);
  return self;

error:
  json_object_put(jso);
  splunk_indexer_discovery_reply_free(self);
  return NULL;
}

void
splunk_indexer_discovery_reply_free(SplunkIndexerDiscoveryReply *self)
{
  if (!self)
    return;

  g_ptr_array_unref(self->targets);
  g_ptr_array_unref(self->failover_targets);
  g_free(self);
}

gchar *
splunk_indexer_discovery_extract_error_message(const gchar *body, gsize body_len)
{
  gchar *text = g_strndup(body, body_len);
  gchar *result = NULL;

  gchar *msg = strstr(text, "<msg");
  if (msg)
    {
      gchar *start = strchr(msg, '>');
      gchar *end = start ? strstr(start, "</msg>") : NULL;
      if (start && end)
        result = g_strstrip(g_strndup(start + 1, end - start - 1));
    }

  g_free(text);
  return result;
}
