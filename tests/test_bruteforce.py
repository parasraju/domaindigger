from domaindigger.scanner.bruteforce import brute_force


class FakeResolver:
    def __init__(self, table: dict, wildcard: list[str] | None = None):
        self.table = table
        self.wildcard = wildcard

    def resolve_a(self, hostname):
        if self.wildcard is not None and hostname not in self.table:
            return self.wildcard
        return self.table.get(hostname)

    def resolve_batch(self, hostnames):
        return {h: self.resolve_a(h) for h in hostnames}


def test_brute_force_resolves():
    resolver = FakeResolver({"www.example.com": ["1.2.3.4"], "mail.example.com": None})
    result = brute_force("example.com", ["www", "mail", "ftp"], resolver)
    assert [r["subdomain"] for r in result] == ["www.example.com"]
    assert result[0]["ips"] == ["1.2.3.4"]


def test_brute_force_filters_wildcard():
    resolver = FakeResolver(table={}, wildcard=["1.2.3.4"])
    result = brute_force("example.com", ["www", "mail"], resolver)
    assert result == []


def test_brute_force_progress():
    resolver = FakeResolver({"www.example.com": ["1.2.3.4"]})
    seen = []
    brute_force("example.com", ["www", "mail"], resolver, on_progress=seen.append)
    assert seen == [1, 2]
