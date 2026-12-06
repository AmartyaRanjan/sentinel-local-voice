"""Regression for SOLVED.md S2: concurrent searches on one Knowledge instance must never fail."""
from concurrent.futures import ThreadPoolExecutor

from knowledge import Knowledge


def test_concurrent_search_never_fails():
    kb = Knowledge()
    qs = ["What is the daily transfer limit?", "How long is my login valid on this call?", "मेरा बैलेंस कितना है?"]
    with ThreadPoolExecutor(64) as ex:
        res = list(ex.map(lambda i: kb.search(qs[i % 3]), range(1500)))
    assert all(r["hits"] for r in res)
