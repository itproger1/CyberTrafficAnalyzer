"""Контрактные тесты портов захвата ``PacketSourcePort`` и ``PacketDecoderPort``.

Проверяют, что протоколы прикладного слоя (CONTRACT §12, M7.1 §1.1) имеют
зафиксированные имена и сигнатуры методов, а минимальные реализации-стабы
удовлетворяют ``runtime_checkable``-проверке. Реальные адаптеры проверяются
собственными тестами; здесь проверяется только форма контракта.
"""

import inspect
from typing import get_type_hints

from cybertraffic_analyzer.application.ports import PacketDecoderPort, PacketSourcePort
from cybertraffic_analyzer.domain.network.entities.capture import (
    BatchRead,
    CaptureStatistics,
    LinkLayer,
    RawFrame,
    SourceCapabilities,
    SourceKind,
    SourceMetadata,
)
from cybertraffic_analyzer.domain.traffic.entities.packet import NetworkPacket


class _StubSource:
    """Минимальная корректная реализация ``PacketSourcePort``."""

    def capabilities(self) -> SourceCapabilities:
        return SourceCapabilities.for_file()

    def open(self) -> SourceMetadata:
        return SourceMetadata(
            kind=SourceKind.FILE,
            source_ref="sample.pcap",
            link_layer=LinkLayer.ETHERNET,
            description="",
            file_name="sample.pcap",
            file_bytes=24,
            file_sha256="0" * 64,
        )

    def read_batch(self, max_frames: int, timeout_s: float) -> BatchRead:
        return BatchRead(frames=(), eof=True)

    def statistics(self) -> CaptureStatistics:
        return CaptureStatistics()

    def close(self) -> None:
        return None


class _StubDecoder:
    """Минимальная корректная реализация ``PacketDecoderPort``."""

    def decode(self, frame: RawFrame) -> NetworkPacket | None:
        return None


def test_stub_source_satisfies_protocol() -> None:
    assert isinstance(_StubSource(), PacketSourcePort)


def test_stub_decoder_satisfies_protocol() -> None:
    assert isinstance(_StubDecoder(), PacketDecoderPort)


def test_source_protocol_method_set_is_closed() -> None:
    declared = {
        name
        for name, member in vars(PacketSourcePort).items()
        if callable(member) and not name.startswith("_")
    }
    assert declared == {"capabilities", "open", "read_batch", "statistics", "close"}


def test_decoder_protocol_method_set_is_closed() -> None:
    declared = {
        name
        for name, member in vars(PacketDecoderPort).items()
        if callable(member) and not name.startswith("_")
    }
    assert declared == {"decode"}


def test_incomplete_source_stub_fails_isinstance() -> None:
    class _Partial:
        def capabilities(self) -> SourceCapabilities:
            return SourceCapabilities.for_live()

        def open(self) -> SourceMetadata:
            raise AssertionError("не вызывается в этом тесте")

    assert not isinstance(_Partial(), PacketSourcePort)


def test_decoder_stub_without_decode_fails_isinstance() -> None:
    class _NoDecode:
        pass

    assert not isinstance(_NoDecode(), PacketDecoderPort)


def test_read_batch_signature_is_positional_named() -> None:
    signature = inspect.signature(PacketSourcePort.read_batch)
    params = list(signature.parameters.values())[1:]
    assert [p.name for p in params] == ["max_frames", "timeout_s"]
    assert all(p.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD for p in params)
    assert get_type_hints(PacketSourcePort.read_batch)["return"] is BatchRead


def test_source_protocol_return_annotations_match_contract() -> None:
    assert get_type_hints(PacketSourcePort.capabilities)["return"] is SourceCapabilities
    assert get_type_hints(PacketSourcePort.open)["return"] is SourceMetadata
    assert get_type_hints(PacketSourcePort.statistics)["return"] is CaptureStatistics
    assert get_type_hints(PacketSourcePort.close)["return"] is type(None)


def test_decode_signature_accepts_raw_frame_returns_packet_or_none() -> None:
    signature = inspect.signature(PacketDecoderPort.decode)
    params = list(signature.parameters.values())[1:]
    assert [p.name for p in params] == ["frame"]
    hints = get_type_hints(PacketDecoderPort.decode)
    assert hints["frame"] is RawFrame
    assert hints["return"] == NetworkPacket | None
    source = inspect.getsource(PacketDecoderPort.decode)
    assert "NetworkPacket | None" in source


def test_stub_source_returns_valid_domain_objects() -> None:
    source = _StubSource()
    assert source.capabilities().kind is SourceKind.FILE
    metadata = source.open()
    assert metadata.file_sha256
    batch = source.read_batch(max_frames=10, timeout_s=0.1)
    assert batch.eof and batch.frames == ()
    assert source.statistics() == CaptureStatistics()
    source.close()


def test_stub_decoder_returns_none_for_any_frame() -> None:
    frame = RawFrame(
        seq=0,
        captured_at_us=1_700_000_000_000_000,
        link_layer=LinkLayer.ETHERNET,
        payload=b"\x00" * 16,
        truncated=False,
    )
    assert _StubDecoder().decode(frame) is None
