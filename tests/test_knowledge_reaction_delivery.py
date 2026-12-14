from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

from azazel_edge.integrations.reaction_delivery import ReactionDelivery


def test_worker_outage_does_not_block_producer_and_recovery_posts_next_line():
    sender = ReactionDelivery("knowledge.invalid", "synthetic", capacity=1)
    entered, release = Event(), Event()

    def unavailable(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        raise TimeoutError

    with patch("azazel_edge.integrations.reaction_delivery.HTTPSConnection") as factory:
        connection = factory.return_value
        connection.request.side_effect = unavailable
        assert sender.offer(b'{"id":1}\n')
        with ThreadPoolExecutor(max_workers=1) as worker:
            attempt = worker.submit(sender.drain_one)
            assert entered.wait(3)
            try:
                assert sender.offer(b'{"id":2}\n')
                assert not sender.offer(b'{"id":3}\n')
            finally:
                release.set()
            assert attempt.result()
        connection.request.side_effect = None
        connection.getresponse.return_value.status = 202
        assert sender.drain_one()
        assert connection.request.call_args.args == ("POST", "/v1/reactions")
        assert connection.request.call_args.kwargs["body"] == b'{"id":2}\n'
        assert not sender.drain_one()
        assert sender.stats() == {"pending": 0, "overflow": 1, "delivery_failed": 1, "accepted": 1}


def test_rejects_multiline_and_oversize_payloads():
    sender = ReactionDelivery("knowledge.invalid", "synthetic")
    for line in (b"", b"{}", b"{}\n{}\n", b"x" * 16384 + b"\n"):
        assert not sender.offer(line)
    assert sender.stats() == {"pending": 0, "invalid": 4}


def test_background_shutdown_counts_backlog_while_request_finishes():
    sender = ReactionDelivery("knowledge.invalid", "synthetic")
    entered, release = Event(), Event()

    def stall(*args, **kwargs):
        entered.set()
        assert release.wait(3)

    with patch("azazel_edge.integrations.reaction_delivery.HTTPSConnection") as factory:
        factory.return_value.request.side_effect = stall
        factory.return_value.getresponse.return_value.status = 202
        sender.start()
        sender.start()
        try:
            assert sender.offer(b'{}\n')
            assert entered.wait(3)
            assert sender.offer(b'{}\n')
            assert not sender.stop(timeout=0)
            assert not sender.offer(b'{}\n')
        finally:
            release.set()
            assert sender.stop()
        assert factory.call_count == 1
        assert sender.stats() == {"accepted": 1, "shutdown_dropped": 1, "closed": 1, "pending": 0}


def test_foreground_service_owns_worker_and_restores_signal_handler(tmp_path):
    import signal
    from azazel_edge.outcome.reaction_export import service_reaction_sink

    token = tmp_path / "token"
    token.write_text("synthetic")
    token.chmod(0o600)
    previous = signal.getsignal(signal.SIGTERM)
    with patch("azazel_edge.outcome.reaction_export.ReactionDelivery") as factory:
        with service_reaction_sink(None, None, None) as disabled:
            assert disabled is None
        factory.assert_not_called()
        with service_reaction_sink("localhost:9443", token, "edge1") as sink:
            assert callable(sink)
            factory.return_value.start.assert_called_once()
        factory.return_value.stop.assert_called_once()
    assert signal.getsignal(signal.SIGTERM) == previous
