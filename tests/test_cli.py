import domaindigger.cli as cli


def test_parse_args_defaults():
    args = cli.parse_args(["example.com"])
    assert args.domain == "example.com"
    assert args.threads == 20
    assert args.bruteforce is False
    assert args.format is None


def test_validate_domain_accepts_valid():
    assert cli.validate_domain("Example.COM") == "example.com"
    assert cli.validate_domain("sub.example.co.uk") == "sub.example.co.uk"
    assert cli.validate_domain("my-host.example.io") == "my-host.example.io"


def test_validate_domain_rejects_invalid():
    bad = [
        "",
        "example",
        "http://example.com",
        "-bad.com",
        "a..com",
        "exa_mple.com",
        "127.0.0.1",
    ]
    for d in bad:
        assert cli.validate_domain(d) is None, d


def test_main_invalid_domain(capsys):
    assert cli.main(["--no-banner", "not a domain"]) == 1


def test_run_no_subs(monkeypatch):
    monkeypatch.setattr(cli, "gather_passive", lambda domain: {})
    args = cli.parse_args(["--no-banner", "example.com"])
    assert cli.run(args) == 0
