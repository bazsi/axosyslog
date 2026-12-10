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

#include "splunk-indexer-discovery-protocol.h"

#include <string.h>

/* test vectors captured from a Universal Forwarder talking to a cluster manager */
#define SECRET "lab-discovery-key"
#define SIGNING_KEY "O0BAXRorTgautBAuuqdqmyMFfKTDQxfphvZ50sahNmb59HZYJbe9nTxLeXimYUCswABfHsl4wloR1SED3a+ARw=="

typedef struct _DigestVector
{
  const gchar *nonce;
  const gchar *timestamp;
  const gchar *guid;
  const gchar *digest;
} DigestVector;

static const DigestVector digest_vectors[] =
{
  {
    "26255f7bc622e048d75c4aa88f608b5a", "1796916838", "241A5456-B5C2-4960-BF5D-4140D9B50872",
    "v2,o1ruIMWCptm2l8dmO6YIJUa3aeTCrrFUTEYK7IcTewhfowm6f0relWMMsMnRsReBMs1syp+4qKQ9JVEVPO/qnQ=="
  },
  {
    "14d496bf741fdcf712159e9ebaf371cb", "1796916868", "241A5456-B5C2-4960-BF5D-4140D9B50872",
    "v2,fniOzpx5tmHTy1hTXpsVn3kiBGvlLDP0b53ktw7hnHk9arMZi32jcgUSsJrKhPscIbJq0ispwRHupCQt9l77ZQ=="
  },
  {
    "23ad656cbbb3317d110929f54831c540", "1796917246", "3F1F5418-00F3-470C-A3BC-038D509D535B",
    "v2,uOGwHyzV3fre8HSlpVFwSvqkOkAqT9cbEaLdNZsFANYfqP0QZlEHiUaIW/ZrB416MPv42nCRaaMokLP8Drlj6g=="
  },
};

Test(splunk_indexer_discovery_protocol, test_signing_key_derivation)
{
  gchar *key = splunk_indexer_discovery_derive_signing_key(SECRET, strlen(SECRET));

  cr_assert_str_eq(key, SIGNING_KEY);
  cr_assert_eq(strlen(key), SPLUNK_INDEXER_DISCOVERY_SIGNING_KEY_LEN);
  g_free(key);
}

Test(splunk_indexer_discovery_protocol, test_body)
{
  gchar *body = splunk_indexer_discovery_format_body("default", "241A5456-B5C2-4960-BF5D-4140D9B50872");

  cr_assert_str_eq(body, "site=default&guid=241A5456-B5C2-4960-BF5D-4140D9B50872&failover=true");
  cr_assert_eq(strlen(body), 68);
  g_free(body);

  body = splunk_indexer_discovery_format_body("site 1&x", "guid");
  cr_assert_str_eq(body, "site=site%201%26x&guid=guid&failover=true");
  g_free(body);
}

Test(splunk_indexer_discovery_protocol, test_digest_vectors)
{
  for (gsize i = 0; i < G_N_ELEMENTS(digest_vectors); i++)
    {
      const DigestVector *v = &digest_vectors[i];
      gchar *body = splunk_indexer_discovery_format_body("default", v->guid);
      gchar *digest = splunk_indexer_discovery_sign(SIGNING_KEY, v->nonce, v->timestamp,
                                                    SPLUNK_INDEXER_DISCOVERY_METHOD,
                                                    SPLUNK_INDEXER_DISCOVERY_PATH,
                                                    body, strlen(body));

      cr_assert_str_eq(digest, v->digest, "digest mismatch in vector %" G_GSIZE_FORMAT, i + 1);
      g_free(digest);
      g_free(body);
    }
}

Test(splunk_indexer_discovery_protocol, test_nonce)
{
  gchar *nonce1 = splunk_indexer_discovery_generate_nonce();
  gchar *nonce2 = splunk_indexer_discovery_generate_nonce();

  cr_assert_eq(strlen(nonce1), SPLUNK_INDEXER_DISCOVERY_NONCE_LEN);
  for (const gchar *p = nonce1; *p; p++)
    cr_assert(g_ascii_isxdigit(*p) && !g_ascii_isupper(*p), "invalid nonce character: %c", *p);
  cr_assert_str_neq(nonce1, nonce2);

  g_free(nonce1);
  g_free(nonce2);
}

Test(splunk_indexer_discovery_protocol, test_reply_parsing)
{
  const gchar *json =
    "{\"targets\":[{\"hostport\":\"172.18.0.4:9997\",\"ssl\":false,\"indexing_disk_space\":999360233472},"
    "{\"hostport\":\"[fd00::2]:9998\",\"ssl\":true,\"indexing_disk_space\":42,\"unknown\":1}],"
    "\"failover_targets\":[],\"heartbeat_period_ms\":30100,\"something_new\":\"ignored\"}";
  GError *error = NULL;

  SplunkIndexerDiscoveryReply *reply = splunk_indexer_discovery_reply_parse(json, -1, &error);
  cr_assert_not_null(reply, "%s", error ? error->message : "");

  cr_assert_eq(reply->targets->len, 2);
  cr_assert_eq(reply->failover_targets->len, 0);
  cr_assert_eq(reply->heartbeat_period_ms, 30100);

  SplunkIndexerTarget *target = g_ptr_array_index(reply->targets, 0);
  cr_assert_str_eq(target->host, "172.18.0.4");
  cr_assert_eq(target->port, 9997);
  cr_assert_not(target->ssl);
  cr_assert_eq(target->indexing_disk_space, 999360233472);

  target = g_ptr_array_index(reply->targets, 1);
  cr_assert_str_eq(target->host, "fd00::2");
  cr_assert_eq(target->port, 9998);
  cr_assert(target->ssl);

  gchar *formatted = splunk_indexer_target_format(target);
  cr_assert_str_eq(formatted, "[fd00::2]:9998");
  g_free(formatted);

  splunk_indexer_discovery_reply_free(reply);
}

Test(splunk_indexer_discovery_protocol, test_reply_without_optional_fields)
{
  SplunkIndexerDiscoveryReply *reply = splunk_indexer_discovery_reply_parse("{\"targets\":[{\"hostport\":\"idx:1\"}]}",
                                       -1, NULL);
  cr_assert_not_null(reply);
  cr_assert_eq(reply->targets->len, 1);
  cr_assert_eq(reply->failover_targets->len, 0);
  cr_assert_eq(reply->heartbeat_period_ms, 0);

  SplunkIndexerTarget *target = g_ptr_array_index(reply->targets, 0);
  cr_assert_str_eq(target->host, "idx");
  cr_assert_eq(target->port, 1);
  cr_assert_eq(target->indexing_disk_space, 0);
  splunk_indexer_discovery_reply_free(reply);
}

Test(splunk_indexer_discovery_protocol, test_invalid_replies)
{
  const gchar *invalid_replies[] =
  {
    "",
    "not json",
    "[]",
    "{}",
    "{\"targets\":{}}",
    "{\"targets\":[{}]}",
    "{\"targets\":[{\"hostport\":\"no-port\"}]}",
    "{\"targets\":[{\"hostport\":\"host:\"}]}",
    "{\"targets\":[{\"hostport\":\"host:99999\"}]}",
    "{\"targets\":[{\"hostport\":\":9997\"}]}",
    "{\"targets\":[{\"hostport\":\"[::1:9997\"}]}",
    "{\"targets\":[],\"failover_targets\":3}",
  };

  for (gsize i = 0; i < G_N_ELEMENTS(invalid_replies); i++)
    {
      GError *error = NULL;
      SplunkIndexerDiscoveryReply *reply = splunk_indexer_discovery_reply_parse(invalid_replies[i], -1, &error);

      cr_assert_null(reply, "reply accepted: %s", invalid_replies[i]);
      cr_assert_not_null(error, "no error for: %s", invalid_replies[i]);
      g_clear_error(&error);
    }
}

Test(splunk_indexer_discovery_protocol, test_error_message)
{
  const gchar *body =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<response>\n"
    "  <messages>\n"
    "    <msg type=\"WARN\">call not properly authenticated</msg>\n"
    "  </messages>\n"
    "</response>\n";

  gchar *message = splunk_indexer_discovery_extract_error_message(body, strlen(body));
  cr_assert_str_eq(message, "call not properly authenticated");
  g_free(message);

  cr_assert_null(splunk_indexer_discovery_extract_error_message("garbage", 7));
}
