"""RubyGems' fix writer: Gemfile.lock (specs, an exact DEPENDENCIES requirement, CHECKSUMS) and an exactly pinned Gemfile move;
a new version with other runtime dependencies is refused with bundler's own command."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cordon_scanner.cloud.fixer import DependencyFixer, FixRefused, FixSpec
from support import ROOT

OLD, NEW = "13.2.0", "13.2.1"
SUM_OLD, SUM_NEW = "a" * 64, "b" * 64
LOCK = f"""GEM
  remote: https://rubygems.org/
  specs:
    rails (7.0.0)
      rake (>= 12.2)
    rake ({OLD})
    rake-compiler (1.0)
      rake

PLATFORMS
  ruby

DEPENDENCIES
  rails
  rake (= {OLD})
  rake-compiler

CHECKSUMS
  rails (7.0.0) sha256={"c" * 64}
  rake ({OLD}) sha256={SUM_OLD}
  rake-compiler (1.0) sha256={"d" * 64}

BUNDLED WITH
   2.6.0
"""


class Kit:
    @staticmethod
    def options(**over: Any) -> dict[str, Any]:
        payload = {"checksum": SUM_NEW, "dependencies_from": [], "dependencies_to": []}
        payload.update(over)
        return {
            "ecosystem": "rubygems",
            "name": "rake",
            "from_version": OLD,
            "to_version": NEW,
            "branch": f"cordon/fix-rake-{NEW}",
            "commit_message": f"Bump rake from {OLD} to {NEW}",
            "payload": payload,
        }


class TestRubygems:
    def test_the_gems_lines_move_and_another_gem_with_the_same_prefix_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Gemfile.lock").write_text(LOCK, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "Gemfile.lock"
        ]
        text = (tmp_path / "Gemfile.lock").read_text(encoding="utf-8")
        assert f"    rake ({NEW})\n" in text and f"  rake (= {NEW})\n" in text
        assert f"  rake ({NEW}) sha256={SUM_NEW}\n" in text
        assert "rake-compiler (1.0)" in text and "      rake (>= 12.2)" in text, (
            "a dependency line is not a spec"
        )
        assert OLD not in text and SUM_OLD not in text

    def test_an_exact_pin_in_the_gemfile_moves_and_a_pessimistic_one_does_not(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Gemfile.lock").write_text(LOCK, encoding="utf-8")
        (tmp_path / "Gemfile").write_text(
            f'source "https://rubygems.org"\ngem "rake", "{OLD}"\ngem "rails", "~> 7.0"\n',
            encoding="utf-8",
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert f'gem "rake", "{NEW}"' in (tmp_path / "Gemfile").read_text(encoding="utf-8")

    def test_a_pessimistic_requirement_admits_the_new_version_and_is_left_alone(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Gemfile.lock").write_text(LOCK, encoding="utf-8")
        (tmp_path / "Gemfile").write_text("gem 'rake', '~> 13.2.0'\n", encoding="utf-8")
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / "Gemfile").read_text(encoding="utf-8") == "gem 'rake', '~> 13.2.0'\n"

    def test_a_lock_without_a_checksums_section_is_written_without_one(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Gemfile.lock").write_text(
            LOCK.split("CHECKSUMS")[0] + "BUNDLED WITH\n   2.4.0\n", encoding="utf-8"
        )
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        text = (tmp_path / "Gemfile.lock").read_text(encoding="utf-8")
        assert "CHECKSUMS" not in text and f"    rake ({NEW})" in text

    def test_crlf_endings_stay_crlf(self, tmp_path: Path) -> None:
        (tmp_path / "Gemfile.lock").write_bytes(LOCK.replace("\n", "\r\n").encode())
        DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        text = (tmp_path / "Gemfile.lock").read_bytes().decode()
        assert text.count("\n") == text.count("\r\n")

    def test_different_runtime_dependencies_are_refused_with_bundlers_command(self) -> None:
        with pytest.raises(FixRefused, match=r"bundle update --conservative rake"):
            FixSpec.from_options(Kit.options(dependencies_to=["rack:>= 2"]))

    def test_nothing_that_pins_the_old_version_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "Gemfile.lock").write_text(LOCK.replace(OLD, "13.1.0"), encoding="utf-8")
        with pytest.raises(FixRefused, match=r"pins rake 13\.2\.0"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))

    @pytest.mark.parametrize(
        "over", [{"checksum": "x"}, {"checksum": "A" * 64}, {"dependencies_from": "x"}]
    )
    def test_a_payload_that_is_not_what_the_registry_gives_is_refused(self, over) -> None:
        with pytest.raises(FixRefused):
            FixSpec.from_options(Kit.options(**over))

    def test_the_payload_the_platform_builds_from_the_registrys_answer_is_applied(
        self, tmp_path: Path
    ) -> None:
        shared = json.loads(
            (ROOT / "tests/unit/cloud/fixes/payloads/rubygems.json").read_text(encoding="utf-8")
        )
        (tmp_path / "Gemfile.lock").write_text(LOCK, encoding="utf-8")
        document = Kit.options()
        document["payload"] = shared["payload"]
        DependencyFixer.apply(tmp_path, FixSpec.from_options(document))
        assert f"  rake ({NEW}) sha256={shared['payload']['checksum']}\n" in (
            tmp_path / "Gemfile.lock"
        ).read_text(encoding="utf-8")


class TestWhatTheWriterCannotMoveWholly:
    """A lock the writer cannot move consistently is refused with bundler's command, never half moved."""

    BUNDLER = r"bundle update --conservative rake"

    def refuse(self, tmp_path: Path, lock: str, match: str) -> None:
        (tmp_path / "Gemfile.lock").write_text(lock, encoding="utf-8")
        with pytest.raises(FixRefused, match=match):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options()))
        assert (tmp_path / "Gemfile.lock").read_text(encoding="utf-8") == lock

    def test_a_platform_build_of_the_gem_in_specs_is_refused(self, tmp_path: Path) -> None:
        lock = LOCK.replace(
            f"    rake ({OLD})\n", f"    rake ({OLD})\n    rake ({OLD}-x86_64-linux)\n"
        )
        self.refuse(tmp_path, lock, self.BUNDLER)

    def test_a_platform_build_of_the_gem_in_checksums_is_refused(self, tmp_path: Path) -> None:
        lock = LOCK.replace(
            f"  rake ({OLD}) sha256={SUM_OLD}\n",
            f"  rake ({OLD}) sha256={SUM_OLD}\n  rake ({OLD}-arm64-darwin) sha256={'e' * 64}\n",
        )
        self.refuse(tmp_path, lock, self.BUNDLER)

    @pytest.mark.parametrize("requirement", [f"= {OLD}", f">= 12, = {OLD}"])
    def test_another_gem_that_needs_exactly_the_old_version_is_refused(
        self, tmp_path: Path, requirement: str
    ) -> None:
        lock = LOCK.replace(
            "    rake-compiler (1.0)\n      rake\n",
            f"    rake-compiler (1.0)\n      rake ({requirement})\n",
        )
        self.refuse(tmp_path, lock, self.BUNDLER)

    def test_a_dependent_that_admits_the_new_version_does_not_stop_the_fix(
        self, tmp_path: Path
    ) -> None:
        lock = LOCK.replace(
            "    rake-compiler (1.0)\n      rake\n",
            "    rake-compiler (1.0)\n      rake (~> 13.0)\n",
        )
        (tmp_path / "Gemfile.lock").write_text(lock, encoding="utf-8")
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(Kit.options())) == [
            "Gemfile.lock"
        ]


DISCOURSE = (
    ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures" / "Gemfile.lock.discourse"
).read_text(encoding="utf-8")
RACK_NEW = json.loads(
    (
        ROOT / "tests" / "unit" / "cloud" / "fixes" / "fix_captures" / "rubygems-rack-2.2.26.json"
    ).read_text(encoding="utf-8")
)


class TestDiscoursesRealLock:
    """Discourse's own Gemfile.lock (one commit, bundler's own layout with GEM, GIT, PATH, PLATFORMS, DEPENDENCIES and
    CHECKSUMS sections). rack 2.2.25 moves to 2.2.26 with the sha256 rubygems.org serves for it."""

    @staticmethod
    def options(name: str, old: str, new: str, checksum: str) -> dict[str, Any]:
        return {
            "ecosystem": "rubygems",
            "name": name,
            "from_version": old,
            "to_version": new,
            "branch": f"cordon/fix-{name}-{new}",
            "commit_message": f"Bump {name} from {old} to {new}",
            "payload": {"checksum": checksum, "dependencies_from": [], "dependencies_to": []},
        }

    def test_the_spec_line_and_the_checksum_line_move_and_every_other_line_is_as_it_was(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Gemfile.lock").write_text(DISCOURSE, encoding="utf-8")
        options = self.options("rack", "2.2.25", "2.2.26", RACK_NEW["sha"])
        assert DependencyFixer.apply(tmp_path, FixSpec.from_options(options)) == ["Gemfile.lock"]
        before = DISCOURSE.splitlines()
        after = (tmp_path / "Gemfile.lock").read_text(encoding="utf-8").splitlines()
        assert len(before) == len(after)
        moved = [(b, a) for b, a in zip(before, after, strict=True) if b != a]
        assert [b.split(" sha256=")[0] for b, _ in moved] == [
            "    rack (2.2.25)",
            "  rack (2.2.25)",
        ]
        assert [a for _, a in moved] == [
            "    rack (2.2.26)",
            f"  rack (2.2.26) sha256={RACK_NEW['sha']}",
        ]

    def test_the_range_in_dependencies_and_the_dependents_ranges_are_left_alone(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Gemfile.lock").write_text(DISCOURSE, encoding="utf-8")
        DependencyFixer.apply(
            tmp_path,
            FixSpec.from_options(self.options("rack", "2.2.25", "2.2.26", RACK_NEW["sha"])),
        )
        text = (tmp_path / "Gemfile.lock").read_text(encoding="utf-8")
        assert "\n  rack (< 3)\n" in text and "      rack (>= 1.2.0)\n" in text

    def test_a_gem_with_platform_builds_in_the_real_lock_is_refused_with_bundlers_command(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "Gemfile.lock").write_text(DISCOURSE, encoding="utf-8")
        options = self.options("nokogiri", "1.19.7", "1.19.8", "f" * 64)
        with pytest.raises(FixRefused, match=r"bundle update --conservative nokogiri"):
            DependencyFixer.apply(tmp_path, FixSpec.from_options(options))
        assert (tmp_path / "Gemfile.lock").read_text(encoding="utf-8") == DISCOURSE

    def test_a_real_lock_kept_in_crlf_stays_in_crlf(self, tmp_path: Path) -> None:
        (tmp_path / "Gemfile.lock").write_bytes(DISCOURSE.replace("\n", "\r\n").encode("utf-8"))
        DependencyFixer.apply(
            tmp_path,
            FixSpec.from_options(self.options("rack", "2.2.25", "2.2.26", RACK_NEW["sha"])),
        )
        raw = (tmp_path / "Gemfile.lock").read_bytes()
        assert raw.count(b"\n") == raw.count(b"\r\n") and b"rack (2.2.26)" in raw
