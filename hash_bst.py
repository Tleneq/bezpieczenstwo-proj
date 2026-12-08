"""Funkcja skrótu (256-bit) oparta na binarnym drzewie poszukiwań (BST) i SHA-256.

Zgodna ze specyfikacją z sekcji 3 zaktualizowanej dokumentacji:
- Wzór (1): h(v) = SHA256(BE32(w[v]) || BE32(v) || h(left(v)) || h(right(v)))
- Wzór (2): H(M) = SHA256(BE64(L) || h(root))
"""

from __future__ import annotations

import hashlib
import struct

NIL: int = -1
H_NULL: bytes = b"\x00" * 32

# Format zapisu indeksu węzła v:
# ">I" = BE32(v) zgodnie ze Wzorem (1) w sekcji 3.3 (4 bajty)
# ">Q" = BE64(v) zgodnie z pseudokodem Algorytmu 3 w sekcji 4 (8 bajtów)
INDEX_FMT: str = ">I"


def bytes_to_words(data: bytes) -> list[int]:
    """Dzieli ciąg bajtów M na n = ceil(L / 4) słów 32-bitowych (big-endian)."""
    if not data:
        return []

    remainder = len(data) % 4
    if remainder != 0:
        data = data + b"\x00" * (4 - remainder)

    n = len(data) // 4
    return list(struct.unpack(f">{n}I", data))


def buduj_bst(w: list[int], n: int) -> tuple[int, list[int], list[int]]:
    """Algorytm 2: Iteracyjna budowa drzewa BST o kluczu (w[i], i).

    Reguła porównania:
    - w[i] < w[cur]  -> przejdź w lewo
    - w[i] >= w[cur] -> przejdź w prawo (duplikaty kierowane w prawo)
    """
    left = [NIL] * n
    right = [NIL] * n
    root = NIL

    for i in range(n):
        if root == NIL:
            root = i
        else:
            cur = root
            while True:
                if w[i] < w[cur]:
                    if left[cur] == NIL:
                        left[cur] = i
                        break
                    cur = left[cur]
                else:
                    if right[cur] == NIL:
                        right[cur] = i
                        break
                    cur = right[cur]

    return root, left, right


def oblicz_hash_drzewa(
    root: int, left: list[int], right: list[int], w: list[int], n: int
) -> bytes:
    """Algorytm 3 (wariant iteracyjny z sekcji 3.4): Oblicza skrót w kolejności post-order."""
    if root == NIL:
        return H_NULL

    h: list[bytes | None] = [None] * n
    stack: list[int] = []
    last = NIL
    cur = root

    while stack or cur != NIL:
        if cur != NIL:
            stack.append(cur)
            cur = left[cur]
        else:
            top = stack[-1]
            if right[top] != NIL and right[top] != last:
                cur = right[top]
            else:
                hl = H_NULL if left[top] == NIL else h[left[top]]
                hr = H_NULL if right[top] == NIL else h[right[top]]
                assert hl is not None and hr is not None

                # Wzór (1): SHA256(BE32(w[v]) || BE32(v) || hl || hr)
                node_payload = (
                    struct.pack(">I", w[top])
                    + struct.pack(INDEX_FMT, top)
                    + hl
                    + hr
                )
                h[top] = hashlib.sha256(node_payload).digest()
                last = stack.pop()

    assert h[root] is not None
    return h[root]


def hash_bst(data: bytes) -> bytes:
    """Algorytm 1: Oblicza 256-bitowy skrót (32 bajty) ciągu bajtów M."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Wejście M musi być obiektem typu bytes.")

    raw = bytes(data)
    length = len(raw)
    words = bytes_to_words(raw)
    n = len(words)

    root, left, right = buduj_bst(words, n)
    h_root = oblicz_hash_drzewa(root, left, right, words, n)

    # Wzór (2): SHA256(BE64(L) || h(root))
    final_payload = struct.pack(">Q", length) + h_root
    return hashlib.sha256(final_payload).digest()


def hash_bst_hex(data: bytes) -> str:
    """Zwraca skrót funkcji HASH_BST w postaci 64-znakowego ciągu szesnastkowego."""
    return hash_bst(data).hex()


if __name__ == "__main__":
    wektory = [
        ("pusty ciąg", b""),
        ('"abc"', b"abc"),
        ('"abc" + 0x00', b"abc\x00"),
        ("BE32(50, 30, 70, 20, 40)", struct.pack(">5I", 50, 30, 70, 20, 40)),
        ("BE32(50, 70, 30, 20, 40)", struct.pack(">5I", 50, 70, 30, 20, 40)),
    ]
    for nazwa, dane in wektory:
        print(f"{nazwa:26s} (L={len(dane):2d}) -> {hash_bst_hex(dane)}")