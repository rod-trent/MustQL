from pathlib import Path

from mustql.deps import collect_dependencies


SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "vulnerable"


def test_vulnerable_sample_keeps_public_cve_pins():
    rows = collect_dependencies(SAMPLE)
    names = {(row["Ecosystem"], row["Name"], row["Version"]) for row in rows}
    assert ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1") in names
    assert ("PyPI", "PyYAML", "5.3.1") in names
    assert ("PyPI", "flask", "2.0.0") in names
    assert ("PyPI", "requests", "2.19.0") in names
    assert ("npm", "lodash", "4.17.15") in names
    assert ("RubyGems", "rack", "2.0.6") in names
    assert ("Go", "github.com/gin-gonic/gin", "1.6.3") in names
    assert ("NuGet", "Newtonsoft.Json", "12.0.1") in names
    assert ("Packagist", "twig/twig", "v1.42.0") in names
    assert ("crates.io", "smallvec", "0.6.13") in names
