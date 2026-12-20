---
date: 2026-12-19
severity: medium
caught_by: external-audit
related_commits:
  - a51c3e7 (the task brief, 2026-10-02: every display string goes through the one context filter)
  - WORKING (a section prints as text; what the task matched is packed first; the named file picks the first chapter)
gates_added:
  - tests/test_brief_retrieval.py::test_brief_prints_the_chapter_for_the_named_file
  - tests/test_brief_retrieval.py::test_most_of_the_kit_s_sections_print_as_text
  - tests/test_task_brief.py::test_brief_prints_a_section_that_names_commands
  - tests/test_task_brief.py::test_brief_withholds_a_section_that_reads_like_an_instruction
  - tests/test_task_brief.py::test_passage_the_task_matched_comes_before_standing_items
  - tests/test_task_brief.py::test_first_passage_is_from_the_chapter_that_covers_the_path
  - tests/test_task_brief.py::test_section_text_cannot_start_an_item_of_its_own
  - tests/test_task_brief.py::test_section_filter_is_bounded_on_text_built_to_be_slow
  - tests/test_task_brief.py::test_json_nested_past_the_reader_is_a_diagnostic_not_a_crash
  - tests/test_hook_scripts.py::test_session_handoff_history_marks_inside_a_keyword
  - tests/test_task_brief.py::test_a_lone_placeholder_prints_and_a_tag_does_not
  - tests/test_task_brief.py::test_one_pass_withholds_what_a_placeholder_would_hide
  - tests/test_task_brief.py::test_one_pass_leaves_no_tag_and_a_second_pass_changes_nothing
  - tests/test_vault.py::test_an_index_nested_past_the_json_reader_is_refused_in_words
  - tests/test_host_sandbox.py::test_settings_nested_past_the_json_reader_are_refused_without_a_traceback
  - tests/test_task_brief.py::test_lesson_record_units_survive_json_nested_past_the_reader
---

# The brief named chapters and printed none of their text

## What happened

An outside audit of v3.15.0 asked the task brief eight questions at its
default budget and found the expected chapter's file name in five answers,
and in all eight at twice the budget. It called this a packing problem: the
brief filled with the four objectives and up to eight lessons before any
passage the task matched.

Reproducing it showed more. Where a passage was printed, its text was not.
The line under each chapter's name was the same placeholder, the one that
stands for a line that reads like an instruction or a command. At twice the
budget 80 of the 84 passages printed were that placeholder and no question
got text from its own chapter: the audit's eight of eight counted file names.

Across the kit's own knowledge chapters and decisions, 86 of 106 sections
printed as the placeholder. The brief had done this since it shipped on
2026-10-02.

## Why it happened

The brief sends every string it shows through the filter written for what a
session start injects: one-line history summaries and todo labels. That
filter treats a backtick as a command, because in a todo label it is one.
A knowledge section is Markdown. A backtick is how it names a file. The
filter joins the section into one line first, so one backtick anywhere
replaced the whole section.

The packing order came from the order the collectors were written in:
objectives, lessons, bus claims, findings, and the ranked passages last.

The ranking used the task's words and never the file the caller named. The
chapters already declare which files they cover, in the map the drift gate
enforces.

## Why our tooling didn't catch it

The brief's tests build a small project whose one section is a plain
sentence. No test section held a backtick, so none met the filter the way a
real chapter does. The tests asserted that an item for the right file was in
the report, by path. A placeholder has the right path.

Nothing ran the brief against the kit's own chapters and looked at what came
out. The audit did, and scored names.

## Preventative gate added

- A section of a knowledge chapter or a decision goes through its own filter.
  It keeps the instruction, role, credential, invisible-character and markup
  filters and leaves out the command-word one. It also reads the start of
  every line, where the old filter saw only the first: 3 of 106 sections are
  now withheld, each still named with its line. Bus lines, lessons and
  objectives keep the stricter filter.
- A test counts how many of the kit's sections the filter withholds and fails
  above one in twenty.
- Order: an active claim, the best passage from a chapter that covers a named
  file, the best passage anywhere, the lessons, then passages near the best
  score. Objectives, expired claims and findings come last and are counted by
  kind, with where to read them, when they do not fit.
- A passage takes at most a third of the room and is cut at a word, with the
  section's full size in its header.
- `tests/test_brief_retrieval.py` asks 35 questions about the kit's own
  chapters at the default budget and requires the chapter's text, not its
  name.

## What the measurement showed

Scored on printed text of the expected chapter, at the default budget:

| Questions | v3.15.4 | Text and order | With the named file |
|---|---|---|---|
| The audit's 8 (tuned on) | 0 | 8 | 8 |
| 17 held back | 0 | 13 | 17 |
| 4 traps | 0 | 1 | 4 |
| 6 held back, file covered by several chapters | 0 | 6 | 6 |

The 17 were written before any change and run once. Their expected chapters
come from the coverage map, so they cannot judge the step that reads that
map; the last row was written before that step, from the chapters' text. No
model was run: this measures what the brief prints, not whether an answer
built on it is right.

## What reviews of the fix found

Timing the new filter before any review, on inputs built to be slow, found
the line check taking 199 seconds on a section of 48,000 blank lines: it
searched the whole section with a pattern that opens with any whitespace.
Each line is now matched on its own, and a test bounds the time.

Two independent reviews then found nothing blocking. One compared the old
and new filters on 55 inputs and found that only command names pass the new
one and not the old; it fuzzed 449 briefs and none exceeded its budget. These
points were fixed before release:

- A combining mark on a letter, a composed accent, or a format character
  between two letters left a keyword readable and unscanned. This was in the
  fold every directive filter shares, so it also covered session start, the
  bus and memory notes. The fold now drops marks and format characters.
- An order behind a list, quote or heading marker, or wrapped in emphasis,
  was not read as one.
- A coverage map, or a lesson line, nested deeper than the JSON reader allows
  raised out of the brief. Both are now a diagnostic.
- A body's first characters began a line of the brief, so a section could
  open with text shaped like an item header or the footer. This predates the
  change, and more sections print now. Every body is printed indented.
- The flag that switches an agent's permission prompts off is not a
  command's name, and still withholds a section.

Left for the next release: the vault index, the sandbox settings reader and
the lesson record units raise a traceback on the same nested input. Each
fails loudly and changes nothing.

## Carry-forward rule

A filter moved to a new kind of text is measured on that text: count how
much of the real corpus it lets through before it ships. A check on output
looks at the content a reader gets. A name, a path or a row being present
says the item was selected, not that anything was shown.

## Follow-up in v3.15.6

The readers left above are done: the vault index, the sandbox settings reader
and the lesson record units, and the lessons validator with them. Each refuses
JSON nested past the reader in words and changes nothing.

A second gap showed when a fixed brief was read: the markup filter removed
anything between angle brackets, so `--task "<outcome>"` printed as
`--task " "`. 17 of the 106 sections had such a placeholder. A lone
placeholder now prints as `{outcome}`. It has to be one to three plain words
of at most 24 characters, with no closing tag of that name in the section,
not an element that never closes, not opening with a role's name, and not
shaped like a key and its value.

A review of that change found it had opened a hole. A placeholder placed in
front of a role marker, as in `<x>system:`, hid the marker from the line
check, where the removed tag had not. The line check now reads a placeholder
both ways: skipped, and as its own words. The same pass also handles a tag
that forms when the lines are joined. Before, one pass left a complete tag in
933 of 20,000 hostile test inputs and the brief's second pass removed it; one
pass now leaves none.
