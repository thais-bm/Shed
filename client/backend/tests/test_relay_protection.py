
import pytest

from backend.relay_protection import ReplayWindow


def test_accepts_first_sequence():
    window = ReplayWindow(size=64)

    assert window.accept(1) is True


def test_accepts_sequential_messages():
    window = ReplayWindow(size=64)

    assert window.accept(1) is True
    assert window.accept(2) is True
    assert window.accept(3) is True


def test_rejects_duplicate_sequence():
    window = ReplayWindow(size=64)

    assert window.accept(10) is True
    assert window.accept(10) is False


def test_accepts_messages_out_of_order():
    window = ReplayWindow(size=64)

    assert window.accept(10) is True
    assert window.accept(12) is True
    assert window.accept(11) is True


def test_rejects_duplicate_out_of_order_message():
    window = ReplayWindow(size=64)

    assert window.accept(10) is True
    assert window.accept(12) is True
    assert window.accept(11) is True

    assert window.accept(11) is False


def test_rejects_sequence_outside_window():
    window = ReplayWindow(size=4)

    assert window.accept(10) is True
    assert window.accept(14) is True

    # Janela atual: 11, 12, 13, 14
    assert window.accept(10) is False


def test_accepts_oldest_sequence_inside_window():
    window = ReplayWindow(size=4)

    assert window.accept(10) is True
    assert window.accept(14) is True

    # 11 é a sequência mais antiga ainda permitida
    assert window.accept(11) is True


def test_large_jump_resets_window():
    window = ReplayWindow(size=4)

    assert window.accept(10) is True
    assert window.accept(100) is True

    assert window.accept(10) is False
    assert window.accept(99) is True


def test_rejects_negative_sequence():
    window = ReplayWindow()

    assert window.accept(-1) is False


def test_rejects_invalid_sequence_type():
    window = ReplayWindow()

    assert window.accept("10") is False
    assert window.accept(None) is False


def test_window_size_must_be_positive():
    with pytest.raises(ValueError):
        ReplayWindow(size=0)


def test_window_size_one():
    window = ReplayWindow(size=1)

    assert window.accept(1) is True
    assert window.accept(2) is True
    assert window.accept(1) is False
