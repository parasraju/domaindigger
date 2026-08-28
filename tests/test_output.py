import json

from domaindigger.utils.output import export_csv, export_json, export_txt

RESULTS = [
    {"subdomain": "a.example.com", "ips": ["1.2.3.4"], "resolved": True, "http_status": 200, "open_ports": [80, 443]},
    {"subdomain": "b.example.com", "ips": ["5.6.7.8"], "resolved": True},
]


def test_export_json(tmp_path):
    path = tmp_path / "out.json"
    export_json(RESULTS, str(path))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert [r["subdomain"] for r in data] == ["a.example.com", "b.example.com"]


def test_export_csv(tmp_path):
    path = tmp_path / "out.csv"
    export_csv(RESULTS, str(path))
    text = path.read_text(encoding="utf-8")
    assert "subdomain,ip,http_status,https_status,open_ports" in text
    assert "a.example.com,1.2.3.4,200,," in text


def test_export_txt(tmp_path):
    path = tmp_path / "out.txt"
    export_txt(RESULTS, str(path))
    text = path.read_text(encoding="utf-8")
    assert "a.example.com [1.2.3.4] HTTP:200" in text
    assert "b.example.com [5.6.7.8]" in text
