from domaindigger.utils.resolver import _RESOLVERS, _rotated_servers


def test_rotated_servers_covers_each_resolver_once():
    first = list(_rotated_servers())
    second = list(_rotated_servers())
    assert len(first) == len(_RESOLVERS)
    assert len(second) == len(_RESOLVERS)
    assert sorted(first) == sorted(_RESOLVERS)
    assert sorted(second) == sorted(_RESOLVERS)
    assert first[0] != second[0]
