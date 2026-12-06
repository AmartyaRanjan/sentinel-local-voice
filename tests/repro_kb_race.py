"""Reproduce the day-run crash: one Knowledge instance searched from many threads at once
(as 96 concurrent calls do). Prints the number of searches that raised."""
import collections, sys, threading
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, __import__("pathlib").Path(__file__).resolve().parents[1].as_posix())
from knowledge import Knowledge

QS = ["What is the daily transfer limit?", "How long is my login valid on this call?",
      "Can I cancel a transfer after confirming?", "Is there a fee for transfers?", "मेरा बैलेंस कितना है?"]
kb = Knowledge()
errs, n = collections.Counter(), int(sys.argv[1]) if len(sys.argv) > 1 else 3000
lock = threading.Lock()
def go(i):
    try:
        r = kb.search(QS[i % len(QS)])
        assert r["hits"], "no hits"
    except Exception as e:
        with lock:
            errs[f"{type(e).__name__}: {e}"[:70]] += 1
with ThreadPoolExecutor(96) as ex:
    list(ex.map(go, range(n)))
print(f"searches={n} failed={sum(errs.values())}", dict(errs.most_common(5)))
