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

#include "splunk-indexer-discovery.h"
#include "splunk-indexer-discovery-protocol.h"
#include "splunk-indexer-discovery-targets.h"
#include "socket/afsocket-signals.h"
#include "persist-state.h"
#include "apphook.h"
#include "messages.h"

#include <curl/curl.h>
#include <string.h>
#include <time.h>

#define SPLUNK_INDEXER_DISCOVERY_PLUGIN "splunk-indexer-discovery"
#define GUID_PERSIST_NAME "splunk-indexer-discovery.guid"

/* used until the manager tells otherwise, the forwarder polls at about this rate */
#define DEFAULT_POLL_INTERVAL_MS 30000
#define MIN_POLL_INTERVAL_MS 1000
/* a target is avoided for this long after a connection to it failed */
#define TARGET_FAILURE_TIMEOUT_MS 60000
/* forwarders move to another indexer every 30 seconds (autoLBFrequency) */
#define DEFAULT_ROTATE_INTERVAL 30
#define MAX_REPLY_SIZE (1024 * 1024)

struct _SplunkIndexerDiscovery
{
  LogDriverPlugin super;

  gchar *url;
  gchar *pass4symmkey;
  gchar *user;
  gchar *password;
  gchar *site;
  gchar *guid;
  gint timeout;
  gchar *ca_file;
  gchar *ca_dir;
  gboolean peer_verify;

  LogDriver *driver;
  gchar *request_url;
  gchar *signing_key;
  gchar *effective_guid;

  GThread *thread;
  GMutex lock;
  GCond cond;
  /* the fields below are protected by lock */
  gboolean exit_requested;
  gboolean first_poll_done;
  SplunkIndexerTargets *targets;
  gchar *last_targets_description;
};

/* options */

void
splunk_indexer_discovery_set_url(SplunkIndexerDiscovery *self, const gchar *url)
{
  g_free(self->url);
  self->url = g_strdup(url);
}

void
splunk_indexer_discovery_set_pass4symmkey(SplunkIndexerDiscovery *self, const gchar *pass4symmkey)
{
  g_free(self->pass4symmkey);
  self->pass4symmkey = g_strdup(pass4symmkey);
}

void
splunk_indexer_discovery_set_user(SplunkIndexerDiscovery *self, const gchar *user)
{
  g_free(self->user);
  self->user = g_strdup(user);
}

void
splunk_indexer_discovery_set_password(SplunkIndexerDiscovery *self, const gchar *password)
{
  g_free(self->password);
  self->password = g_strdup(password);
}

void
splunk_indexer_discovery_set_site(SplunkIndexerDiscovery *self, const gchar *site)
{
  g_free(self->site);
  self->site = g_strdup(site);
}

void
splunk_indexer_discovery_set_guid(SplunkIndexerDiscovery *self, const gchar *guid)
{
  g_free(self->guid);
  self->guid = g_strdup(guid);
}

void
splunk_indexer_discovery_set_timeout(SplunkIndexerDiscovery *self, gint timeout)
{
  self->timeout = timeout;
}

void
splunk_indexer_discovery_set_ca_file(SplunkIndexerDiscovery *self, const gchar *ca_file)
{
  g_free(self->ca_file);
  self->ca_file = g_strdup(ca_file);
}

void
splunk_indexer_discovery_set_ca_dir(SplunkIndexerDiscovery *self, const gchar *ca_dir)
{
  g_free(self->ca_dir);
  self->ca_dir = g_strdup(ca_dir);
}

void
splunk_indexer_discovery_set_peer_verify(SplunkIndexerDiscovery *self, gboolean peer_verify)
{
  self->peer_verify = peer_verify;
}

static gboolean
_uses_rest_credentials(SplunkIndexerDiscovery *self)
{
  return self->user != NULL;
}

static EVTTAG *
_location_tag(SplunkIndexerDiscovery *self)
{
  return log_expr_node_location_tag(self->driver->super.expr_node);
}

/* polling, runs in the discovery thread */

typedef struct _PollResult
{
  SplunkIndexerDiscoveryReply *reply;
  gchar *error;
} PollResult;

static size_t
_write_reply(char *ptr, size_t size, size_t nmemb, void *userdata)
{
  GString *reply = (GString *) userdata;
  gsize len = size * nmemb;

  if (reply->len + len > MAX_REPLY_SIZE)
    return 0;

  g_string_append_len(reply, ptr, len);
  return len;
}

static int
_check_exit_requested(void *clientp, curl_off_t dltotal, curl_off_t dlnow, curl_off_t ultotal, curl_off_t ulnow)
{
  SplunkIndexerDiscovery *self = (SplunkIndexerDiscovery *) clientp;

  /* non-zero aborts the transfer */
  return g_atomic_int_get(&self->exit_requested);
}

static struct curl_slist *
_append_header(struct curl_slist *headers, const gchar *name, const gchar *value)
{
  gchar *header = g_strdup_printf("%s: %s", name, value);
  headers = curl_slist_append(headers, header);
  g_free(header);
  return headers;
}

static struct curl_slist *
_build_headers(SplunkIndexerDiscovery *self, const gchar *body, GError **error)
{
  struct curl_slist *headers = NULL;

  headers = _append_header(headers, "Content-Type", SPLUNK_INDEXER_DISCOVERY_CONTENT_TYPE);
  headers = curl_slist_append(headers, "Connection: close");
  headers = curl_slist_append(headers, "Expect:");

  if (_uses_rest_credentials(self))
    return headers;

  /* every request, retries included, needs a fresh nonce */
  gchar *nonce = splunk_indexer_discovery_generate_nonce();
  gchar *timestamp = g_strdup_printf("%" G_GINT64_FORMAT, (gint64) time(NULL));
  gchar *digest = nonce ? splunk_indexer_discovery_sign(self->signing_key, nonce, timestamp,
                                                        SPLUNK_INDEXER_DISCOVERY_METHOD,
                                                        SPLUNK_INDEXER_DISCOVERY_PATH,
                                                        body, strlen(body)) : NULL;

  if (digest)
    {
      headers = _append_header(headers, "x-splunk-lm-nonce", nonce);
      headers = _append_header(headers, "x-splunk-lm-timestamp", timestamp);
      headers = _append_header(headers, "x-splunk-digest", digest);
    }
  else
    {
      g_set_error(error, SPLUNK_INDEXER_DISCOVERY_ERROR, 0, "Error signing the request");
      curl_slist_free_all(headers);
      headers = NULL;
    }

  g_free(nonce);
  g_free(timestamp);
  g_free(digest);
  return headers;
}

static void
_setup_tls(SplunkIndexerDiscovery *self, CURL *curl)
{
  if (self->ca_file)
    curl_easy_setopt(curl, CURLOPT_CAINFO, self->ca_file);
  if (self->ca_dir)
    curl_easy_setopt(curl, CURLOPT_CAPATH, self->ca_dir);

  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, self->peer_verify ? 1L : 0L);
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, self->peer_verify ? 2L : 0L);
}

static gchar *
_format_http_error(glong status, GString *reply)
{
  gchar *message = splunk_indexer_discovery_extract_error_message(reply->str, reply->len);
  gchar *result;

  if (status == 401)
    result = g_strdup_printf("HTTP 401, the cluster manager rejected the credentials (%s), check %s",
                             message ? message : "no details",
                             "pass4symmkey(), or user() and password(), and that the clocks are in sync");
  else
    result = g_strdup_printf("HTTP %ld (%s)", status, message ? message : "no details");

  g_free(message);
  return result;
}

static PollResult
_poll_manager(SplunkIndexerDiscovery *self)
{
  PollResult result = { 0 };
  GError *error = NULL;
  gchar *body = splunk_indexer_discovery_format_body(self->site, self->effective_guid);
  GString *reply = g_string_new(NULL);
  CURL *curl = NULL;
  gchar errbuf[CURL_ERROR_SIZE] = { 0 };
  glong status = 0;

  struct curl_slist *headers = _build_headers(self, body, &error);
  if (!headers)
    {
      result.error = g_strdup(error->message);
      g_clear_error(&error);
      goto exit;
    }

  curl = curl_easy_init();
  if (!curl)
    {
      result.error = g_strdup("Error initializing libcurl");
      goto exit;
    }

  curl_easy_setopt(curl, CURLOPT_URL, self->request_url);
  curl_easy_setopt(curl, CURLOPT_POST, 1L);
  curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
  curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long) strlen(body));
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, "axosyslog/" SYSLOG_NG_VERSION);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, _write_reply);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, reply);
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long) self->timeout);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_FORBID_REUSE, 1L);
  curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
  curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, _check_exit_requested);
  curl_easy_setopt(curl, CURLOPT_XFERINFODATA, self);
  _setup_tls(self, curl);

  if (_uses_rest_credentials(self))
    {
      curl_easy_setopt(curl, CURLOPT_HTTPAUTH, (long) CURLAUTH_BASIC);
      curl_easy_setopt(curl, CURLOPT_USERNAME, self->user);
      curl_easy_setopt(curl, CURLOPT_PASSWORD, self->password ? self->password : "");
    }

  CURLcode code = curl_easy_perform(curl);
  if (code != CURLE_OK)
    {
      result.error = g_strdup(errbuf[0] ? errbuf : curl_easy_strerror(code));
      goto exit;
    }

  curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
  if (status != 200)
    {
      result.error = _format_http_error(status, reply);
      goto exit;
    }

  result.reply = splunk_indexer_discovery_reply_parse(reply->str, reply->len, &error);
  if (!result.reply)
    {
      result.error = g_strdup_printf("Invalid reply from the cluster manager: %s", error->message);
      g_clear_error(&error);
    }

exit:
  if (curl)
    curl_easy_cleanup(curl);
  curl_slist_free_all(headers);
  g_string_free(reply, TRUE);
  g_free(body);
  return result;
}

static gchar *
_describe_targets(GPtrArray *targets)
{
  GString *description = g_string_new(NULL);

  for (guint i = 0; i < targets->len; i++)
    {
      SplunkIndexerTarget *target = g_ptr_array_index(targets, i);
      gchar *hostport = splunk_indexer_target_format(target);

      if (i > 0)
        g_string_append_c(description, ',');
      g_string_append_printf(description, "%s%s", hostport, target->ssl ? "(ssl)" : "");
      g_free(hostport);
    }
  return g_string_free(description, FALSE);
}

/* returns the time until the next poll */
static gint64
_apply_reply(SplunkIndexerDiscovery *self, SplunkIndexerDiscoveryReply *reply)
{
  gchar *description = _describe_targets(reply->targets);

  if (reply->targets->len == 0)
    msg_warning("splunk-indexer-discovery: the cluster manager returned no indexers, keeping the previous ones",
                evt_tag_str("url", self->url),
                evt_tag_str("site", self->site),
                _location_tag(self));

  g_mutex_lock(&self->lock);
  /* never forget the indexers because of a bad reply */
  if (reply->targets->len > 0)
    splunk_indexer_targets_update(self->targets, reply->targets);

  gboolean changed = g_strcmp0(description, self->last_targets_description) != 0;
  g_free(self->last_targets_description);
  self->last_targets_description = description;
  g_mutex_unlock(&self->lock);

  gint64 poll_interval = reply->heartbeat_period_ms > 0 ? reply->heartbeat_period_ms : DEFAULT_POLL_INTERVAL_MS;
  poll_interval = MAX(poll_interval, MIN_POLL_INTERVAL_MS);

  if (changed && reply->targets->len > 0)
    msg_notice("splunk-indexer-discovery: indexers discovered",
               evt_tag_str("url", self->url),
               evt_tag_str("indexers", description),
               evt_tag_long("heartbeat_period_ms", poll_interval),
               _location_tag(self));
  else
    msg_debug("splunk-indexer-discovery: indexers unchanged",
              evt_tag_str("url", self->url),
              evt_tag_long("heartbeat_period_ms", poll_interval),
              _location_tag(self));

  return poll_interval;
}

static gint64
_poll(SplunkIndexerDiscovery *self, gint64 last_poll_interval)
{
  msg_debug("splunk-indexer-discovery: polling the cluster manager",
            evt_tag_str("url", self->request_url),
            evt_tag_str("guid", self->effective_guid),
            _location_tag(self));

  PollResult result = _poll_manager(self);

  if (result.reply)
    {
      gint64 poll_interval = _apply_reply(self, result.reply);
      splunk_indexer_discovery_reply_free(result.reply);
      return poll_interval;
    }

  if (!g_atomic_int_get(&self->exit_requested))
    msg_error("splunk-indexer-discovery: error querying the cluster manager, keeping the previous indexers",
              evt_tag_str("url", self->request_url),
              evt_tag_str("error", result.error),
              evt_tag_long("retry_ms", last_poll_interval),
              _location_tag(self));
  g_free(result.error);
  return last_poll_interval;
}

static gpointer
_discovery_thread(gpointer s)
{
  SplunkIndexerDiscovery *self = (SplunkIndexerDiscovery *) s;
  gint64 poll_interval = DEFAULT_POLL_INTERVAL_MS;

  app_thread_start();
  while (!g_atomic_int_get(&self->exit_requested))
    {
      poll_interval = _poll(self, poll_interval);

      g_mutex_lock(&self->lock);
      self->first_poll_done = TRUE;
      g_cond_broadcast(&self->cond);

      gint64 deadline = g_get_monotonic_time() + poll_interval * G_TIME_SPAN_MILLISECOND;
      while (!self->exit_requested)
        {
          if (!g_cond_wait_until(&self->cond, &self->lock, deadline))
            break;
        }
      g_mutex_unlock(&self->lock);
    }
  app_thread_stop();
  return NULL;
}

static void
_start_thread(SplunkIndexerDiscovery *self)
{
  g_mutex_lock(&self->lock);
  self->exit_requested = FALSE;
  self->first_poll_done = FALSE;
  g_mutex_unlock(&self->lock);

  self->thread = g_thread_new("splunk-idx-disc", _discovery_thread, self);

  /* Give the first poll a chance to finish, so that the first connections
   * already go to the discovered indexers instead of the configured host. */
  g_mutex_lock(&self->lock);
  gint64 deadline = g_get_monotonic_time() + (self->timeout + 1) * G_TIME_SPAN_SECOND;
  while (!self->first_poll_done)
    {
      if (!g_cond_wait_until(&self->cond, &self->lock, deadline))
        break;
    }
  g_mutex_unlock(&self->lock);
}

static void
_stop_thread(SplunkIndexerDiscovery *self)
{
  if (!self->thread)
    return;

  g_mutex_lock(&self->lock);
  g_atomic_int_set(&self->exit_requested, TRUE);
  g_cond_broadcast(&self->cond);
  g_mutex_unlock(&self->lock);

  g_thread_join(self->thread);
  self->thread = NULL;
}

/* slots, run in the main thread */

static gint64
_now_ms(void)
{
  return g_get_monotonic_time() / G_TIME_SPAN_MILLISECOND;
}

static void
_slot_select_destination(SplunkIndexerDiscovery *self, AFSocketSelectDestinationSignalData *data)
{
  g_mutex_lock(&self->lock);
  const SplunkIndexerTarget *target = splunk_indexer_targets_select(self->targets, data->connection_index, _now_ms());
  if (target)
    {
      data->hostname = g_strdup(target->host);
      data->port = target->port;
    }
  gboolean ssl = target ? target->ssl : FALSE;
  g_mutex_unlock(&self->lock);

  if (!target)
    {
      msg_warning("splunk-indexer-discovery: no indexers discovered yet, connecting to the configured host",
                  evt_tag_str("url", self->url),
                  evt_tag_int("connection", data->connection_index),
                  _location_tag(self));
      return;
    }

  if (ssl != data->tls_enabled)
    msg_warning(ssl
                ? "splunk-indexer-discovery: the indexer expects TLS, but the destination is not configured with TLS"
                : "splunk-indexer-discovery: the indexer does not expect TLS, but the destination is configured with TLS",
                evt_tag_str("host", data->hostname),
                evt_tag_int("port", data->port),
                _location_tag(self));

  msg_verbose("splunk-indexer-discovery: indexer selected",
              evt_tag_str("host", data->hostname),
              evt_tag_int("port", data->port),
              evt_tag_int("connection", data->connection_index),
              _location_tag(self));
}

static void
_slot_connection_failed(SplunkIndexerDiscovery *self, AFSocketConnectionFailedSignalData *data)
{
  g_mutex_lock(&self->lock);
  splunk_indexer_targets_connection_failed(self->targets, data->connection_index, _now_ms());
  g_mutex_unlock(&self->lock);
}

/* the connections are moved between the indexers over time, as forwarders do */
static void
_slot_dest_defaults(SplunkIndexerDiscovery *self, AFSocketDestDefaultsSignalData *data)
{
  if (data->rotate_interval < 0)
    data->rotate_interval = DEFAULT_ROTATE_INTERVAL;
}

/* LogDriverPlugin */

static gboolean
_validate_options(SplunkIndexerDiscovery *self)
{
  if (!self->url)
    {
      msg_error("splunk-indexer-discovery: url() is mandatory", _location_tag(self));
      return FALSE;
    }

  if (!self->pass4symmkey && !self->user)
    {
      msg_error("splunk-indexer-discovery: either pass4symmkey() or user() is mandatory", _location_tag(self));
      return FALSE;
    }

  if (self->pass4symmkey && self->user)
    {
      msg_error("splunk-indexer-discovery: pass4symmkey() and user() cannot be used together", _location_tag(self));
      return FALSE;
    }

  return TRUE;
}

static gchar *
_generate_guid(void)
{
  gchar *guid = g_uuid_string_random();
  gchar *upper = g_ascii_strup(guid, -1);
  g_free(guid);
  return upper;
}

/* the cluster manager counts the forwarders by their GUID, so it is kept across restarts */
static void
_init_guid(SplunkIndexerDiscovery *self)
{
  if (self->effective_guid)
    return;

  if (self->guid)
    {
      self->effective_guid = g_strdup(self->guid);
      return;
    }

  GlobalConfig *cfg = log_pipe_get_config(&self->driver->super);
  PersistState *state = cfg ? cfg->state : NULL;

  if (state)
    self->effective_guid = persist_state_lookup_string(state, GUID_PERSIST_NAME, NULL, NULL);

  if (!self->effective_guid)
    {
      self->effective_guid = _generate_guid();
      if (state)
        persist_state_alloc_string(state, GUID_PERSIST_NAME, self->effective_guid, -1);
    }
}

static gboolean
_init_signing_key(SplunkIndexerDiscovery *self)
{
  if (_uses_rest_credentials(self) || self->signing_key)
    return TRUE;

  self->signing_key = splunk_indexer_discovery_derive_signing_key(self->pass4symmkey, strlen(self->pass4symmkey));
  if (!self->signing_key)
    {
      msg_error("splunk-indexer-discovery: error deriving the signing key from pass4symmkey()", _location_tag(self));
      return FALSE;
    }
  return TRUE;
}

static void
_init_request_url(SplunkIndexerDiscovery *self)
{
  gsize len = strlen(self->url);

  while (len > 0 && self->url[len - 1] == '/')
    len--;

  g_free(self->request_url);
  self->request_url = g_strdup_printf("%.*s%s", (gint) len, self->url, SPLUNK_INDEXER_DISCOVERY_PATH);
}

static gboolean
_attach(LogDriverPlugin *s, LogDriver *driver)
{
  SplunkIndexerDiscovery *self = (SplunkIndexerDiscovery *) s;

  self->driver = driver;

  if (!_validate_options(self) || !_init_signing_key(self))
    return FALSE;

  _init_guid(self);
  _init_request_url(self);

  SignalSlotConnector *ssc = driver->signal_slot_connector;
  CONNECT(ssc, signal_afsocket_select_destination, _slot_select_destination, self);
  CONNECT(ssc, signal_afsocket_connection_failed, _slot_connection_failed, self);
  CONNECT(ssc, signal_afsocket_dest_defaults, _slot_dest_defaults, self);

  _start_thread(self);
  return TRUE;
}

static void
_detach(LogDriverPlugin *s, LogDriver *driver)
{
  SplunkIndexerDiscovery *self = (SplunkIndexerDiscovery *) s;

  _stop_thread(self);

  SignalSlotConnector *ssc = driver->signal_slot_connector;
  DISCONNECT(ssc, signal_afsocket_select_destination, _slot_select_destination, self);
  DISCONNECT(ssc, signal_afsocket_connection_failed, _slot_connection_failed, self);
  DISCONNECT(ssc, signal_afsocket_dest_defaults, _slot_dest_defaults, self);
}

static void
_free(LogDriverPlugin *s)
{
  SplunkIndexerDiscovery *self = (SplunkIndexerDiscovery *) s;

  _stop_thread(self);

  g_free(self->url);
  if (self->pass4symmkey)
    memset(self->pass4symmkey, 0, strlen(self->pass4symmkey));
  g_free(self->pass4symmkey);
  g_free(self->user);
  if (self->password)
    memset(self->password, 0, strlen(self->password));
  g_free(self->password);
  g_free(self->site);
  g_free(self->guid);
  g_free(self->ca_file);
  g_free(self->ca_dir);
  g_free(self->request_url);
  if (self->signing_key)
    memset(self->signing_key, 0, strlen(self->signing_key));
  g_free(self->signing_key);
  g_free(self->effective_guid);
  g_free(self->last_targets_description);
  splunk_indexer_targets_free(self->targets);
  g_mutex_clear(&self->lock);
  g_cond_clear(&self->cond);

  log_driver_plugin_free_method(s);
}

SplunkIndexerDiscovery *
splunk_indexer_discovery_new(void)
{
  SplunkIndexerDiscovery *self = g_new0(SplunkIndexerDiscovery, 1);
  log_driver_plugin_init_instance(&self->super, SPLUNK_INDEXER_DISCOVERY_PLUGIN);

  self->super.attach = _attach;
  self->super.detach = _detach;
  self->super.free_fn = _free;

  self->site = g_strdup("default");
  self->timeout = 10;
  self->peer_verify = TRUE;

  g_mutex_init(&self->lock);
  g_cond_init(&self->cond);
  self->targets = splunk_indexer_targets_new(TARGET_FAILURE_TIMEOUT_MS);
  return self;
}
