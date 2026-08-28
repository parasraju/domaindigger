import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from itertools import count

import dns.resolver

_RESOLVERS = [
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
]

_LOCK = threading.Lock()
_COUNTER = count()


def _rotated_servers():
    with _LOCK:
        start = next(_COUNTER) % len(_RESOLVERS)
    for step in range(len(_RESOLVERS)):
        yield _RESOLVERS[(start + step) % len(_RESOLVERS)]


class Resolver:
    def __init__(self, threads: int = 20, timeout: int = 5):
        self.threads = threads
        self.timeout = timeout

    def _query(self, hostname: str, nameserver: str) -> list[str]:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [nameserver]
        r.timeout = self.timeout
        r.lifetime = self.timeout
        answers = r.resolve(hostname, "A", raise_on_no_answer=False)
        return [str(x) for x in answers]

    def resolve_a(self, hostname: str) -> list[str] | None:
        for nameserver in _rotated_servers():
            try:
                return self._query(hostname, nameserver)
            except Exception:
                continue
        return None

    def resolve_batch(self, hostnames: list[str]) -> dict[str, list[str] | None]:
        results = {}
        with ThreadPoolExecutor(max_workers=self.threads) as pool:
            fut = {pool.submit(self.resolve_a, h): h for h in hostnames}
            for f in as_completed(fut):
                h = fut[f]
                try:
                    results[h] = f.result()
                except Exception:
                    results[h] = None
        return results
