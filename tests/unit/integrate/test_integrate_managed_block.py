"""Cordon's block in a file: written, updated, left alone, refused after a hand edit, and removed
so the file is byte for byte what it was."""

from __future__ import annotations

import pytest

from cordon_scanner.integrate.managed import Change, ManagedBlock


class TestWritingTheBlock:
    def test_a_missing_file_is_created_holding_only_the_block(self) -> None:
        outcome = ManagedBlock("#").apply(None, "job: 1\n", "0.7.0")
        assert outcome.change is Change.CREATE
        assert outcome.text is not None
        assert outcome.text.startswith("# cordon:begin version=0.7.0 sha256=")
        assert outcome.text.rstrip().endswith("# cordon:end")
        assert "job: 1\n" in outcome.text

    def test_an_existing_file_keeps_its_own_lines_and_gains_the_block_at_the_end(self) -> None:
        existing = "stages: [build]\nbuild:\n  script: make\n"
        outcome = ManagedBlock("#").apply(existing, "cordon:scan: {}\n", "0.7.0")
        assert outcome.change is Change.ADD
        assert outcome.text is not None
        assert outcome.text.startswith(existing)

    def test_a_rerun_with_the_same_body_changes_nothing(self) -> None:
        block = ManagedBlock("#")
        first = block.apply("a: 1\n", "b: 2\n", "0.7.0").text
        again = block.apply(first, "b: 2\n", "0.7.0")
        assert again.change is Change.UNCHANGED
        assert again.text == first

    def test_a_new_body_replaces_only_the_block(self) -> None:
        block = ManagedBlock("#")
        first = block.apply("a: 1\n", "b: 2\n", "0.7.0").text
        assert first is not None
        updated = block.apply(first + "z: 9\n", "b: 3\n", "0.8.0")
        assert updated.change is Change.UPDATE
        assert updated.text is not None
        assert updated.text.startswith("a: 1\n")
        assert updated.text.endswith("z: 9\n")
        assert "b: 3\n" in updated.text and "b: 2\n" not in updated.text
        assert "version=0.8.0" in updated.text


class TestAHandEdit:
    def test_an_edit_inside_the_block_is_reported_and_not_overwritten(self) -> None:
        block = ManagedBlock("#")
        first = block.apply(None, "b: 2\n", "0.7.0").text
        assert first is not None
        edited = first.replace("b: 2", "b: 20")
        outcome = block.apply(edited, "b: 3\n", "0.7.0")
        assert outcome.change is Change.EDITED_BY_HAND
        assert outcome.text == edited

    def test_force_replaces_the_edit(self) -> None:
        block = ManagedBlock("#")
        first = block.apply(None, "b: 2\n", "0.7.0").text
        assert first is not None
        outcome = block.apply(first.replace("b: 2", "b: 20"), "b: 3\n", "0.7.0", force=True)
        assert outcome.change is Change.UPDATE
        assert outcome.text is not None and "b: 3\n" in outcome.text


class TestRemovingRestoresTheFileExactly:
    @pytest.mark.parametrize(
        "original",
        [
            "stages: [build]\n",
            "stages: [build]",  # no final newline: Cordon added one, and takes it back out
            "",
            "line one\r\nline two\r\n",
        ],
    )
    def test_byte_for_byte(self, original: str) -> None:
        block = ManagedBlock("#")
        written = block.apply(original, "cordon:scan: {}\n", "0.7.0").text
        removed = block.remove(written)
        assert removed.change is Change.REMOVE
        assert removed.text == original

    def test_a_file_cordon_created_is_deleted(self) -> None:
        block = ManagedBlock("//")
        written = block.apply(None, "pipeline {}\n", "0.7.0").text
        assert block.remove(written).change is Change.DELETE

    def test_a_file_cordon_created_and_someone_added_to_is_kept(self) -> None:
        block = ManagedBlock("#")
        written = block.apply(None, "a: 1\n", "0.7.0").text
        assert written is not None
        removed = block.remove(written + "mine: 1\n")
        assert removed.change is Change.REMOVE
        assert removed.text == "mine: 1\n"

    def test_a_file_without_the_block_is_left_alone(self) -> None:
        assert ManagedBlock("#").remove("a: 1\n").change is Change.ABSENT


class TestMarkdown:
    def test_markers_close_on_their_own_line_so_the_document_still_renders(self) -> None:
        block = ManagedBlock("<!--")
        written = block.apply(None, "# Title\n", "0.7.0").text
        assert written is not None
        markers = [line for line in written.splitlines() if line.startswith("<!--")]
        assert markers and all(line.endswith(" -->") for line in markers)
        assert block.apply(written, "# Title\n", "0.7.0").change is Change.UNCHANGED
        assert block.remove(written).change is Change.DELETE
