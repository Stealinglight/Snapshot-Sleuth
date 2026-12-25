"""Results name the image that produced them, as ECS reports it."""

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

# Part of the example in the AWS documentation for the metadata endpoint (version 4)
METADATA = {
    "DockerId": "cd189a933e5849daa93386466019ab50-2495160603",
    "Name": "curl",
    "Image": "111122223333.dkr.ecr.us-west-2.amazonaws.com/curltest:latest",
    "ImageID": "sha256:25f3695bedfb454a50f12d127839a68ad3caf91e451c1da073db34c542c4d2cb",
}
VARIABLE = "ECS_CONTAINER_METADATA_URI_V4"


@pytest.fixture
def image(run_entrypoint, disk):
    """Returns run(): the image in results.json after a run of the container."""
    (disk / "etc").mkdir()
    (disk / "etc" / "passwd").write_text("nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n")

    def run():
        exit_code, results = run_entrypoint("evidence-miner")
        assert (exit_code, results["status"]) == (0, "success")
        return results["metadata"]["image"], results["metadata"]["image_id"]

    return run


@pytest.fixture
def endpoint(monkeypatch):
    """Returns serve(body): starts a metadata endpoint that answers with it."""
    servers = []

    def serve(body):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200 if self.path == "/v4/task-id" else 404)
                self.end_headers()
                self.wfile.write(body)

        servers.append(HTTPServer(("127.0.0.1", 0), Handler))
        threading.Thread(target=servers[-1].serve_forever, daemon=True).start()
        monkeypatch.setenv(VARIABLE, f"http://127.0.0.1:{servers[-1].server_port}/v4/task-id")

    yield serve
    for server in servers:
        server.shutdown()
        server.server_close()


def test_the_image_is_recorded(image, endpoint):
    endpoint(json.dumps(METADATA).encode())
    assert image() == (METADATA["Image"], METADATA["ImageID"])


def test_a_failed_run_also_names_its_image(run_entrypoint, disk, endpoint):
    (disk / "file").write_text("x")
    endpoint(json.dumps(METADATA).encode())
    _, results = run_entrypoint("yara")  # there are no rules
    assert (results["status"], results["metadata"]["image_id"]) == ("failed", METADATA["ImageID"])


def test_outside_ecs_no_image_is_recorded(image, monkeypatch):
    monkeypatch.delenv(VARIABLE, raising=False)
    assert image() == (None, None)


@pytest.mark.parametrize("body", [b"", b"not JSON", b"[]", b"{}"])
def test_a_useless_answer_does_not_stop_the_tool(image, endpoint, body):
    endpoint(body)
    assert image() == (None, None)


def test_an_endpoint_that_does_not_answer_does_not_stop_the_tool(image, monkeypatch):
    with socket.create_server(("127.0.0.1", 0)) as silent:
        monkeypatch.setenv(VARIABLE, f"http://127.0.0.1:{silent.getsockname()[1]}/v4/task-id")
        started = time.monotonic()
        assert image() == (None, None)
        assert time.monotonic() - started < 10
