"""Testy jednostkowe dla funkcji skrótu HASH_BST z wykorzystaniem pytest."""

import hashlib
import random
import struct
import pytest

from hash_bst import (
    H_NULL,
    INDEX_FMT,
    NIL,
    buduj_bst,
    bytes_to_words,
    hash_bst,
    oblicz_hash_drzewa,
)


def hash_wezla_rekurencyjny(
    v: int, left: list[int], right: list[int], w: list[int]
) -> bytes:
    """Dosłowna implementacja funkcji HASH_WĘZŁA z Algorytmu 3 (jako wyrocznia testowa)."""
    if v == NIL:
        return H_NULL
    hl = hash_wezla_rekurencyjny(left[v], left, right, w)
    hr = hash_wezla_rekurencyjny(right[v], left, right, w)
    payload = struct.pack(">I", w[v]) + struct.pack(INDEX_FMT, v) + hl + hr
    return hashlib.sha256(payload).digest()


# --- 1. Weryfikacja dokładnego formatu binarnego (Wzór 1 i Wzór 2) ---


def test_pusty_ciag_wzor_2() -> None:
    """Dla L = 0: h(root) = H_NULL, wynik = SHA256(BE64(0) || H_NULL)."""
    oczekiwany = hashlib.sha256(struct.pack(">Q", 0) + H_NULL).digest()
    assert hash_bst(b"") == oczekiwany


def test_pojedynczy_wezel_bez_prefiksow() -> None:
    """Weryfikuje brak prefiksów 0x01 i 0x02 dla wejścia 'abc' (L = 3)."""
    w0 = 0x61626300  # "abc" dopełnione zerem do 4 bajtów
    h0 = hashlib.sha256(
        struct.pack(">I", w0) + struct.pack(INDEX_FMT, 0) + H_NULL + H_NULL
    ).digest()
    oczekiwany = hashlib.sha256(struct.pack(">Q", 3) + h0).digest()

    assert hash_bst(b"abc") == oczekiwany


def test_przyklad_5_wezlow_krok_po_kroku() -> None:
    """Weryfikuje ręcznie wyliczony przebieg post-order (3 -> 4 -> 1 -> 2 -> 0) dla [50, 30, 70, 20, 40]."""
    w = [50, 30, 70, 20, 40]
    dane = struct.pack(">5I", *w)

    def node(idx: int, hl: bytes, hr: bytes) -> bytes:
        return hashlib.sha256(
            struct.pack(">I", w[idx]) + struct.pack(INDEX_FMT, idx) + hl + hr
        ).digest()

    h3 = node(3, H_NULL, H_NULL)
    h4 = node(4, H_NULL, H_NULL)
    h1 = node(1, h3, h4)
    h2 = node(2, H_NULL, H_NULL)
    h0 = node(0, h1, h2)
    oczekiwany = hashlib.sha256(struct.pack(">Q", 20) + h0).digest()

    assert hash_bst(dane) == oczekiwany


# --- 2. Testy budowy drzewa BST i podziału na słowa ---


def test_podzial_na_slowa_big_endian() -> None:
    assert bytes_to_words(b"") == []
    assert bytes_to_words(b"abc") == [0x61626300]
    assert bytes_to_words(b"abc\x00") == [0x61626300]
    assert bytes_to_words(b"\x00\x00\x00\x01\x02") == [1, 0x02000000]


def test_struktura_bst_klucz_wartosc_indeks() -> None:
    w = [50, 30, 70, 20, 40]
    root, left, right = buduj_bst(w, len(w))

    assert root == 0
    assert left == [1, 3, NIL, NIL, NIL]
    assert right == [2, 4, NIL, NIL, NIL]


def test_bst_duplikaty_kierowane_w_prawo() -> None:
    """Przy równości w[i] == w[cur] algorytm musi przejść w prawo."""
    w = [42, 42, 42, 42]
    root, left, right = buduj_bst(w, len(w))

    assert root == 0
    assert left == [NIL, NIL, NIL, NIL]
    assert right == [1, 2, 3, NIL]


# --- 3. Równoważność algorytmu iteracyjnego i rekurencyjnego ---


def test_zgodnosc_iteracji_z_rekurencja_losowe() -> None:
    rng = random.Random(2026)
    for _ in range(150):
        n = rng.randint(1, 60)
        w = [rng.randint(0, 2**32 - 1) for _ in range(n)]
        root, left, right = buduj_bst(w, n)

        iter_hash = oblicz_hash_drzewa(root, left, right, w, n)
        rec_hash = hash_wezla_rekurencyjny(root, left, right, w)
        assert iter_hash == rec_hash


@pytest.mark.parametrize(
    "w",
    [
        list(range(1, 51)),       # ciąg rosnący (prawy łańcuch)
        list(range(50, 0, -1)),   # ciąg malejący (lewy łańcuch)
        [777] * 40,               # ciąg stały (same duplikaty)
    ],
)
def test_zgodnosc_iteracji_z_rekurencja_zdegenerowane(w: list[int]) -> None:
    root, left, right = buduj_bst(w, len(w))
    assert oblicz_hash_drzewa(root, left, right, w, len(w)) == hash_wezla_rekurencyjny(
        root, left, right, w
    )


# --- 4. Odporność na kolizje i przypadki brzegowe ---


def test_rozroznianie_dopelnienia_zerami() -> None:
    """Długość L w finalizacji rozróżnia 'abc' od 'abc\\x00'."""
    h1 = hash_bst(b"abc")
    h2 = hash_bst(b"abc\x00")
    h3 = hash_bst(b"abc\x00\x00")
    assert len({h1, h2, h3}) == 3


def test_permutacja_dajaca_ten_sam_ksztalt_bst() -> None:
    """Ciągi [50, 30, 70] i [50, 70, 30] dają to samo drzewo, ale różne skróty przez indeks v."""
    m1 = struct.pack(">3I", 50, 30, 70)
    m2 = struct.pack(">3I", 50, 70, 30)
    assert hash_bst(m1) != hash_bst(m2)


def test_efekt_lawinowy_zmiana_jednego_bitu() -> None:
    dane1 = bytearray(b"Bezpieczenstwo danych - projekt BST 2026")
    dane2 = bytearray(dane1)
    dane2[15] ^= 0x01

    h1 = hash_bst(bytes(dane1))
    h2 = hash_bst(bytes(dane2))
    assert h1 != h2

    rozne_bity = sum((b1 ^ b2).bit_count() for b1, b2 in zip(h1, h2))
    assert 80 <= rozne_bity <= 176


def test_glebokie_drzewo_bez_przepelnienia_stosu() -> None:
    """Iteracyjny post-order działa poprawnie dla h = 2500 (ponad limit rekurencji Pythona)."""
    n = 2500
    dane = struct.pack(f">{n}I", *range(n))
    wynik = hash_bst(dane)
    assert isinstance(wynik, bytes)
    assert len(wynik) == 32


def test_walidacja_typu_wejscia() -> None:
    with pytest.raises(TypeError):
        hash_bst("niepoprawny typ str")  # type: ignore[arg-type]