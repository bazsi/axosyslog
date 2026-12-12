#!/usr/bin/env python
#############################################################################
# Copyright (c) 2026 Balazs Scheidler <balazs.scheidler@axoflow.com>
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# As an additional exemption you are allowed to compile & link against the
# OpenSSL libraries as published by the OpenSSL project. See the file
# COPYING for details.
#
#############################################################################
import base64
import hashlib
import hmac
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer

import pytest

SECRET = "lab-discovery-key"
NUM_MESSAGES = 200
GUID_RE = re.compile(r"^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$")
UNAUTHORIZED = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n<response>\n  <messages>\n'
    b'    <msg type="WARN">call not properly authenticated</msg>\n  </messages>\n</response>\n'
)


def _signing_key(secret):
    derived = hashlib.pbkdf2_hmac("sha512", secret.encode(), b"", 100000, 64)
    return base64.b64encode(derived)


class FakeClusterManager:
    """Answers indexer discovery requests the way a Splunk cluster manager does, checking their signature."""

    def __init__(self, port, secret, targets):
        self.signing_key = _signing_key(secret)
        self.targets = targets
        self.requests = []
        self.used_nonces = set()
        manager = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                status = manager.handle(self.path, self.headers, body)
                if status == 200:
                    reply = json.dumps(
                        {"targets": manager.targets, "failover_targets": [], "heartbeat_period_ms": 1000},
                    ).encode()
                    content_type = "application/json; charset=UTF-8"
                else:
                    reply = UNAUTHORIZED
                    content_type = "text/xml; charset=UTF-8"
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def handle(self, path, headers, body):
        nonce = headers.get("x-splunk-lm-nonce")
        timestamp = headers.get("x-splunk-lm-timestamp")
        digest = headers.get("x-splunk-digest")
        message = b"\0".join([nonce.encode(), timestamp.encode(), b"POST", path.encode(), body])
        expected = "v2," + base64.b64encode(hmac.new(self.signing_key, message, hashlib.sha512).digest()).decode()

        valid = (
            path == "/services/indexer_discovery"
            and headers.get("Content-Type", "").startswith("application/x-www-form-urlencoded")
            and re.fullmatch(r"[0-9a-f]{32}", nonce or "") is not None
            and abs(time.time() - int(timestamp)) < 300
            and nonce not in self.used_nonces
            and hmac.compare_digest(digest or "", expected)
        )
        self.used_nonces.add(nonce)
        self.requests.append({"body": body.decode(), "valid": valid})
        return 200 if valid else 401

    def wait_for_requests(self, count, timeout=10):
        deadline = time.monotonic() + timeout
        while len(self.requests) < count and time.monotonic() < deadline:
            time.sleep(0.1)
        return len(self.requests) >= count

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def indexer_ports(port_allocator):
    return [port_allocator(), port_allocator()]


@pytest.fixture
def cluster_manager_factory(port_allocator):
    managers = []

    def create(secret, targets):
        manager = FakeClusterManager(port_allocator(), secret, targets)
        managers.append(manager)
        return manager

    yield create
    for manager in managers:
        manager.close()


def _create_config(config, port_allocator, cluster_manager, indexer_ports, pass4symmkey, num_messages=NUM_MESSAGES, **options):
    # the indexers are set up first, so that they listen by the time the
    # destination connects: a refused indexer is avoided for a minute
    file_destinations = []
    for index, port in enumerate(indexer_ports):
        s2s_source = config.create_splunk_s2s_source(port=port, flags="no-parse")
        file_destination = config.create_file_destination(file_name="indexer%d.log" % index, template=r'"${MESSAGE}\n"')
        config.create_logpath(statements=[s2s_source, file_destination])
        file_destinations.append(file_destination)

    generator = config.create_example_msg_generator_source(
        num=num_messages, freq=0.0001, template=config.stringify("message $(iterate $(+ $_ 1) 0)"),
    )
    destination_options = {"connections": 2, "batch_size": 10}
    destination_options.update(options)
    # the configured host is unused, the discovered indexers are connected to instead
    s2s_destination = config.create_network_destination(
        ip="127.0.0.1",
        port=port_allocator(),
        transport=config.stringify("splunk-s2s"),
        template=config.stringify("$MSG"),
        time_reopen=1,
        splunk_indexer_discovery={
            "url": config.stringify("http://127.0.0.1:%d/" % cluster_manager.server.server_address[1]),
            "pass4symmkey": config.stringify(pass4symmkey),
        },
        **destination_options,
    )
    config.create_logpath(statements=[generator, s2s_destination])
    return file_destinations


def _read_lines(file_destination):
    path = file_destination.get_path()
    lines = path.read_text().splitlines() if path.exists() else []
    # the splunk-s2s source also emits the forwarder info of the S2S handshake
    return [line for line in lines if line.startswith("message ")]


def _targets(indexer_ports, disk_spaces=None):
    disk_spaces = disk_spaces or [999360233472] * len(indexer_ports)
    return [
        {"hostport": "127.0.0.1:%d" % port, "ssl": False, "indexing_disk_space": disk_space}
        for port, disk_space in zip(indexer_ports, disk_spaces)
    ]


def _wait_for_messages(file_destinations, num_messages, timeout=10):
    deadline = time.monotonic() + timeout
    received = [[] for _ in file_destinations]
    while sum(len(lines) for lines in received) < num_messages and time.monotonic() < deadline:
        time.sleep(0.2)
        received = [_read_lines(file_destination) for file_destination in file_destinations]
    return received


def test_splunk_indexer_discovery(config, syslog_ng, port_allocator, cluster_manager_factory, indexer_ports):
    cluster_manager = cluster_manager_factory(SECRET, _targets(indexer_ports))
    file_destinations = _create_config(config, port_allocator, cluster_manager, indexer_ports, SECRET)

    syslog_ng.start(config)

    # the two connections are spread between the two discovered indexers
    received = _wait_for_messages(file_destinations, NUM_MESSAGES)

    all_messages = sorted(int(line.rsplit(" ", 1)[1]) for lines in received for line in lines)
    assert all_messages == list(range(NUM_MESSAGES))
    assert all(len(lines) > 0 for lines in received)

    # it keeps polling at the heartbeat period, each request signed with a fresh nonce
    assert cluster_manager.wait_for_requests(3)
    assert all(request["valid"] for request in cluster_manager.requests)

    guids = set()
    for request in cluster_manager.requests:
        match = re.fullmatch(r"site=default&guid=([^&]+)&failover=true", request["body"])
        assert match is not None
        guids.add(match.group(1))
    assert len(guids) == 1
    assert GUID_RE.match(guids.pop())


def test_splunk_indexer_discovery_wrong_secret(config, syslog_ng, port_allocator, cluster_manager_factory, indexer_ports):
    cluster_manager = cluster_manager_factory(SECRET, _targets(indexer_ports))
    _create_config(config, port_allocator, cluster_manager, indexer_ports, "wrong-secret")

    syslog_ng.start(config)

    assert cluster_manager.wait_for_requests(1)
    assert not cluster_manager.requests[0]["valid"]
    # the first poll happens while the destination initializes
    assert syslog_ng.is_message_in_console_log("call not properly authenticated")


def test_splunk_indexer_discovery_rotation_follows_disk_space(config, syslog_ng, port_allocator, cluster_manager_factory, indexer_ports):
    num_messages = 600
    cluster_manager = cluster_manager_factory(SECRET, _targets(indexer_ports, [2000000000, 1000000000]))
    # a single connection, moved to the next indexer after about 10 messages
    file_destinations = _create_config(
        config, port_allocator, cluster_manager, indexer_ports, SECRET, num_messages=num_messages,
        connections=1, rotate_volume=110,
    )

    syslog_ng.start(config)
    received = _wait_for_messages(file_destinations, num_messages, timeout=30)

    # the indexers acknowledge what they received before the connection is
    # moved, so every message arrives exactly once
    all_messages = sorted(int(line.rsplit(" ", 1)[1]) for lines in received for line in lines)
    assert all_messages == list(range(num_messages))
    assert not syslog_ng.is_message_in_console_log("Messages were not acknowledged in time")

    # the bigger indexer gets about twice as much
    big, small = (len(lines) for lines in received)
    assert 1.5 < big / small < 2.5, (big, small)
