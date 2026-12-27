"""Every rule file in the signatures bucket is used, or the result says which one was not."""

import shutil

import pytest

from conftest import MARKER

PREFIX = "signatures/yara/rules/"


@pytest.fixture
def scan_with(make_tool, aws, disk):
    """Returns scan(rule files): the result of scanning one file that contains MARKER."""
    (disk / "implant").write_bytes(MARKER)

    def scan(files):
        for name, text in files.items():
            aws.objects[PREFIX + name] = text.encode()
        return make_tool("yara")[0].run()

    return scan


def rule(name):
    return 'rule %s { strings: $a = "EVIL_MARKER" condition: $a }' % name


def test_rule_files_with_the_same_name_are_all_used(scan_with):
    names = ["a.yar", "a.yara", "linux/.yar", "linux/a.yar", "windows/a.yar", "windows/old/a.yar"]
    # The same rule in several files is only allowed if each has its own namespace
    result = scan_with({name: rule("same") for name in names})
    assert result.status == "success"
    assert sorted(f.rule_id for f in result.findings) == names
    assert len({f.id for f in result.findings}) == len(names)


def test_a_rule_file_is_used_whatever_the_case_of_its_extension(scan_with):
    result = scan_with({"a.YAR": rule("a"), "b.Yara": rule("b"), "c.yar": rule("c")})
    assert {f.rule_name for f in result.findings} == {"a", "b", "c"}


def test_a_rule_file_can_include_files_from_other_folders(scan_with):
    result = scan_with({
        "linux/a.yar": 'include "../common/b.yar"\ninclude "./c.yar"\nrule a { condition: b and c }',
        "common/b.yar": rule("b"),
        "linux/c.yar": rule("c"),
    })
    assert "a" in {f.rule_name for f in result.findings}


@pytest.mark.parametrize("name", ["../outside.yar", "linux/../../outside.yar", "/outside.yar", "linux//a.yar", "./a.yar"])
def test_a_rule_file_without_a_plain_path_is_refused_and_reported(scan_with, tmp_path, name):
    result = scan_with({"linux/a.yar": rule("good"), name: rule("bad")})
    assert [f.rule_name for f in result.findings] == ["good"]
    assert (result.status, result.errors_count) == ("partial", 1)
    assert result.metadata["rule_files_not_used"] == [PREFIX + name]
    assert [str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*.yar")] == ["rules/linux/a.yar"]


def test_the_result_identifies_the_rules_that_ran(scan_with, aws):
    aws.objects["signatures/yara/version.txt"] = b"2026.1\n"
    result = scan_with({"a.yar": rule("a")})
    assert result.signature_version == "2026.1"
    assert len(result.metadata["rules_sha256"]) == 64


def test_without_a_version_file_the_version_is_a_hash_of_the_rules(scan_with, aws, tmp_path):
    versions = []
    for files in [
        {"a.yar": rule("a"), "x/b.yar": rule("b")},
        {"x/b.yar": rule("b"), "a.yar": rule("a")},
        {"a.yar": rule("a"), "x/c.yar": rule("b")},
        {"a.yar": rule("a"), "x/b.yar": rule("c")},
    ]:
        aws.objects.clear()
        shutil.rmtree(tmp_path / "rules", ignore_errors=True)
        result = scan_with(files)
        assert result.signature_version == f"sha256:{result.metadata['rules_sha256']}"
        versions.append(result.signature_version)
    assert versions[0] == versions[1]
    assert len(set(versions)) == 3
