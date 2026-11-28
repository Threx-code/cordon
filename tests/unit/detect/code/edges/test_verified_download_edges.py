"""The reading steps behind a verified download: comments, release URLs, constants and call order.

Every fixture is inert text; hosts are repositories that do not exist."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from cordon_scanner.detect.code.verified_download import VerifiedDownload as V

GITHUB = '"https://github.com/o/r/releases/download/v1/a.tgz"'


class TestBlankingComments:
    def test_block_and_line_comments_become_spaces_with_offsets_and_lines_kept(self) -> None:
        text = "a /* x\ny */ b // z\nc"
        code = V._code(text, "javascript")
        assert len(code) == len(text)
        assert code.split("\n") == [
            "a" + " " * 5,
            " " * 4 + " b " + " " * 4,
            "c",
        ]

    def test_a_python_comment_is_blanked_and_a_hash_in_a_string_is_not(self) -> None:
        code = V._code("a = 1  # note\nb = '#x'\n", "python")
        assert code.split("\n")[0].strip() == "a = 1"
        assert "'#x'" in code


class TestWhichUrlsAreReleases:
    def test_a_pinned_release_of_the_declared_repository_is_one(self) -> None:
        assert V._downloads_only_releases(f"const U = {GITHUB};", "javascript", "o/r")

    def test_the_same_release_of_another_repository_is_not(self) -> None:
        assert not V._downloads_only_releases(f"const U = {GITHUB};", "javascript", "x/y")
        assert not V._downloads_only_releases(f"const U = {GITHUB};", "javascript", None)

    def test_a_test_of_the_scheme_is_not_a_url(self) -> None:
        code = f'const U = {GITHUB};\nif (u.startsWith("https://")) {{ run(); }}'
        assert V._downloads_only_releases(code, "javascript", "o/r")

    def test_the_start_of_a_concatenation_is_refused(self) -> None:
        code = f'const U = {GITHUB};\nconst base = "https://" + host;'
        assert not V._downloads_only_releases(code, "javascript", "o/r")

    def test_a_dotless_name_in_help_text_is_not_a_host(self) -> None:
        code = f'const U = {GITHUB};\nconst hint = "https://your-mirror/path";'
        assert V._downloads_only_releases(code, "javascript", "o/r")

    def test_a_raw_address_or_an_unlisted_host_is_refused(self) -> None:
        for other in ("https://127.0.0.1/a", "https://files.example.invalid/a"):
            code = f'const U = {GITHUB};\nconst O = "{other}";'
            assert not V._downloads_only_releases(code, "javascript", "o/r")

    def test_a_port_does_not_change_the_host(self) -> None:
        code = 'const U = "https://github.com:443/o/r/releases/download/v1/a.tgz";'
        assert V._downloads_only_releases(code, "javascript", "o/r")

    def test_a_file_with_no_url_downloads_no_release(self) -> None:
        assert not V._downloads_only_releases("const a = 1;", "javascript", "o/r")

    def test_a_download_base_the_environment_can_change_is_refused(self) -> None:
        code = f"const U = {GITHUB};\nconst base = process.env.DOWNLOAD_BASE;"
        assert not V._downloads_only_releases(code, "javascript", "o/r")

    def test_a_setting_of_whoever_runs_the_install_is_not_the_authors(self) -> None:
        code = f"const U = {GITHUB};\nconst proxy = process.env.https_proxy;"
        assert V._downloads_only_releases(code, "javascript", "o/r")

    def test_a_python_environment_read_is_read_the_same_way(self) -> None:
        code = f'U = {GITHUB}\nbase = os.environ.get("MIRROR_URL")\n'
        assert not V._downloads_only_releases(code, "python", "o/r")


class TestReleaseUrl:
    def test_the_cdn_serves_only_npm_packages(self) -> None:
        assert V._release_url("cdn.jsdelivr.net", "/npm/pkg@1/x.js", {}, None)
        assert not V._release_url("cdn.jsdelivr.net", "/gh/o/r/x.js", {}, None)

    def test_a_github_url_without_a_release_download_is_not_pinned(self) -> None:
        assert not V._release_url("github.com", "/o/r/releases/latest/download/a", {}, "o/r")
        assert not V._release_url("github.com", "/o/r/releases/download/", {}, "o/r")

    def test_the_release_must_be_the_declared_repository_and_that_must_be_known(self) -> None:
        path = "/O/R.git/releases/download/v1/a"
        assert V._release_url("github.com", path, {}, "o/r")
        assert not V._release_url("github.com", path, {}, None)
        assert not V._release_url("github.com", path, {}, "o/other")

    def test_a_name_in_the_path_is_resolved_from_a_constant_or_refused(self) -> None:
        path = "/${owner}/r/releases/download/v1/a"
        assert V._release_url("github.com", path, {"owner": "o"}, "o/r")
        assert not V._release_url("github.com", path, {}, "o/r")

    def test_another_host_in_the_list_needs_no_repository(self) -> None:
        assert V._release_url("registry.npmmirror.com", "/-/binary/x", {}, None)


class TestConstants:
    def test_a_name_set_twice_to_different_values_is_dropped(self) -> None:
        code = 'const a = "x";\nconst a = "y";\nconst b = "z";\nconst c = "w";\nconst c = "w";'
        assert V._constants(code, "javascript") == {"b": "z", "c": "w"}

    def test_python_constants_are_read_at_line_starts(self) -> None:
        assert V._constants('a = "x"\na = "y"\nb = "z"\n', "python") == {"b": "z"}


class TestTheDeclaredRepository:
    @pytest.mark.parametrize(
        ("declared", "expected"),
        [
            ("git+https://github.com/Owner/Repo.git", "owner/repo"),
            ("git@github.com:o/r.git", "o/r"),
            ("github:o/r", "o/r"),
            ("o/r", "o/r"),
            ("https://gitlab.com/o/r", None),
            ("nonsense", None),
        ],
    )
    def test_every_npm_spelling_names_owner_and_repo_or_nothing(
        self, declared: str, expected: str | None
    ) -> None:
        assert V.github_repository(declared) == expected


class TestARegistryInstallWithAnUnverifiableHit:
    def test_a_hit_from_the_intel_pack_refuses_it(self) -> None:
        hit = SimpleNamespace(capability=None, rule_id="INTEL.PACKAGE.001")
        assert not V.registry_install("fetch(x)", "javascript", [hit], frozenset({"pkg"}))


class TestWithNoDigestLiteral:
    def test_a_file_that_names_no_digest_is_not_checked_first(self) -> None:
        assert not V._digest_checked_first("const x = 1;", "javascript", "p.js", frozenset())


class TestRegions:
    def test_the_innermost_function_around_a_position_is_its_region(self) -> None:
        frames = [(0, 100, "outer"), (10, 50, "inner")]
        assert V._region(20, frames) == (10, 50)

    def test_a_position_outside_every_function_gets_fifteen_hundred_either_side(self) -> None:
        assert V._region(5, []) == (0, 1505)
        assert V._region(2000, []) == (500, 3500)


class TestFramesOfAScript:
    def test_a_function_whose_braces_never_close_has_no_frames(self) -> None:
        assert V._js_frames("function f() { x") is None

    def test_a_script_that_does_not_parse_has_no_frames(self) -> None:
        assert V._python_frames("def (") is None

    def test_a_python_function_is_one_frame_with_its_name(self) -> None:
        code = "def a():\n    return 1\n"
        assert [(name) for _, _, name in V._python_frames(code) or []] == ["a"]

    def test_a_string_ends_at_its_line_unless_it_is_a_template(self) -> None:
        assert V._brace_pairs("{ 'a\n }") == {0: 6}
        assert V._brace_pairs("{ `a\n` }") == {0: 7}
        assert V._brace_pairs("{ '}' }") == {0: 6}
        assert V._brace_pairs("{ 'a\\'}' }") == {0: 9}


class TestWhereAFunctionIsCalled:
    def test_a_call_is_found_outside_the_function_it_names(self) -> None:
        code = "function a() { return 1; }\nfunction b() { a(); }\nb();"
        frames = V._js_frames(code)
        assert frames is not None
        assert V._calls(code, frames) == {"a": [code.index("a(); }")], "b": [code.rindex("b();")]}

    def test_a_definition_of_a_name_defined_twice_is_not_a_call(self) -> None:
        code = "function a() { return 1; }\nfunction a() { return 2; }\na();"
        frames = V._js_frames(code)
        assert frames is not None
        assert V._calls(code, frames) == {"a": [code.rindex("a();")]}


class TestChains:
    def test_a_function_nobody_calls_ends_the_chain_where_it_is(self) -> None:
        assert V._chain(50, [(0, 100, "f")], {}) == [((0, 100), 50)]

    def test_a_function_is_followed_to_its_first_call(self) -> None:
        assert V._chain(50, [(0, 100, "f")], {"f": [150]}) == [((0, 100), 50), (None, 150)]

    def test_a_function_that_calls_itself_ends_after_twelve_steps(self) -> None:
        assert len(V._chain(50, [(0, 100, "f")], {"f": [50]})) == 12


class TestWhichComesFirst:
    def test_in_one_frame_the_earlier_position_comes_first(self) -> None:
        assert V._before(10, 20, [], {})
        assert not V._before(20, 10, [], {})

    def test_two_functions_called_from_one_call_are_not_ordered(self) -> None:
        frames = [(10, 50, "a"), (60, 90, "b"), (0, 300, "outer")]
        calls = {"a": [100], "b": [100]}
        assert not V._before(20, 70, frames, calls)
        assert not V._before(70, 20, frames, calls)

    def test_chains_that_never_meet_are_not_ordered(self) -> None:
        assert not V._before(50, 500, [(0, 100, "f")], {"f": [50]})
