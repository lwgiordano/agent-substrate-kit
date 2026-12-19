---
date: 2026-12-17
severity: high
caught_by: external-audit
related_commits:
  - c39e25b (v3.15.0: the vault)
  - WORKING (the dotenv text is held to the real readers; a shared key is checked from each project's side)
gates_added:
  - tests/test_vault_readers.py::test_what_the_vault_writes_every_reader_reads_back
  - tests/test_vault_readers.py::test_what_the_vault_reads_every_reader_reads_the_same
  - tests/test_vault_readers.py::test_the_audits_file_reads_the_same_before_and_after_an_edit
  - tests/test_vault.py::test_a_value_inside_a_quoted_note_is_not_an_assignment
  - tests/test_vault.py::test_a_file_the_readers_disagree_on_is_left_byte_for_byte
  - tests/test_vault.py::test_a_project_that_forgot_a_shared_key_keeps_the_one_it_saved_after
  - tests/test_vault.py::test_a_second_project_cannot_add_a_shared_key_under_a_taken_name
  - tests/test_vault.py::test_a_shared_replace_that_misses_a_project_exits_4_and_records_it
  - tests/test_vault.py::test_replace_and_forget_follow_the_file_the_key_was_saved_to
  - tests/test_vault_readers.py::test_a_line_the_vault_reads_every_reader_reads_the_same
  - tests/test_vault.py::test_projects_that_shared_a_key_before_ids_are_still_using_it
  - tests/test_vault.py::test_a_folder_that_is_not_there_stays_listed_as_not_yet_updated
  - tests/test_vault.py::test_who_is_behind_is_on_record_before_the_store_holds_the_new_value
  - tests/test_vault.py::test_nothing_is_read_from_a_file_the_vault_refuses
  - tests/test_vault.py::test_forget_checks_the_recorded_file_before_it_deletes
---

# The vault's writer was checked against the vault's reader

## What happened

An independent audit of v3.15.0 ran the vault as a person would, across
several commands, with harmless values. Three runs ended with a key that was
not what the person had saved, and every command in them had exited 0.

1. **A shared key overwrote a private one.** Project A shared a key. Project B
   took it, forgot it, and saved its own key under the same name. A replaced
   the shared key, and B's own value was overwritten while B's index still
   said `shared: false`. In a second run two projects each ran
   `add K --shared`: both succeeded, and the first kept the old value. In a
   third, one project's write was made to fail: the output said "not updated"
   and the exit code was 0.
2. **Replace and forget lost the file.** A key added to `.env.local` and then
   replaced by name alone was written to `.env`, and the index moved there.
   Forget deleted that copy. The first copy stayed where the program read it.
3. **An edit damaged another value.** A dotenv file held a quoted note that
   spanned lines, one of them starting with the name of a real key further
   down. Replacing that key rewrote the line inside the note and deleted the
   real assignment.

Checking the third finding against the real readers found more than the audit
reported. The writer's stated contract was that python-dotenv, Node and the
dotenv package all read a saved value back as written. They do not:

- python-dotenv expands `${NAME}` inside single quotes, and halves a doubled
  backslash there;
- Node and the dotenv package keep `\"` and `\\` as written inside double
  quotes, so a value holding both a `'` and a `"` or a backslash came back
  with backslashes added;
- a value ending in a backslash, written in single quotes, made python-dotenv
  return no keys at all when a later line of the file held a single quote.

## Why it happened

The dotenv writer and reader were written together from the readers'
documentation. The documentation says single quotes are literal. For
python-dotenv they are not.

The editor worked on physical lines. A dotenv value in quotes may span lines,
and the three readers agree on that, so a line inside such a value looked
like an assignment to the vault and to nothing else.

A shared key's membership was one list, kept by the shared index. Forget in a
project removed the key from that project and left the project on the list.
The writer trusted the list and a matching name in the project's file. Nothing
asked the project whether it was still using the key, and nothing compared
the value about to be overwritten with the value being replaced.

Replace chose its file before it read the index entry, so the default file
won over the recorded one.

## Why our tooling didn't catch it

`test_a_value_reads_back_as_written` wrote each value with the vault and read
it back with the vault. Its cases included `${HOME}` and a value holding both
kinds of quote, the two forms the readers handle differently. The test passed
because the vault's reader was written to the same wrong belief as its writer.
A writer checked against its own reader shows that the two agree with each
other. The claim was about three other programs, and none of them ran.

Each lifecycle test ran one or two commands in one project. The failures need
three or four commands across two projects: share, use, forget, add, replace.
No test went that far, and the security reviews of v3.15.0 looked for ways an
agent could read a key, not for ways a person could lose one.

The failed-write case printed its failure and returned 0. No test asserted
the exit code of a replace that did not reach every project.

## Preventative gate added

- `tests/test_vault_readers.py` runs python-dotenv and Node's `util.parseEnv`
  for real, and the dotenv package where Node can load it. Every value over
  twelve characters the readers treat specially, up to three long, plus 1,500
  longer random ones, is written by the vault and must come back unchanged
  from each reader with the quoted lines around it intact. Every such text
  after `NAME=` is given to the scanner, and where it accepts the text each
  reader must read what the vault reads. In the kit's CI a missing reader
  fails the test. Before release the same comparison was run to five symbols:
  188,498 written values and 155,190 texts, no disagreement.
- The writer refuses a value no form carries. The scanner reads records, not
  lines, and leaves a file byte for byte when a line in it is one the readers
  disagree on.
- A shared key has an id. A project is written by a replace only when its own
  index marks the key shared with that id and the value it holds is the one
  being replaced. Tests run the audit's three shared scenarios to the end.
- A replace that does not reach every project exits 4 and records who is
  behind. A test makes one write fail and asserts the exit code, the record,
  and that `use` in that project finishes the job.
- Replace and forget read the index entry first. A test runs add, replace and
  forget at a non-default path, for a project key and for a shared one.

## What two reviews of the fix found

No way for an agent to read a value, and the audit's four findings fixed on
every path that was run. Both reviews then found what the first comparison
with the readers had left out, because its alphabet was chosen by the author
of the code under test.

- A carriage return that ends no line is a line break to python-dotenv and
  not to Node: `K=old<CR>Z=keep` was one record, and a replace of K deleted
  Z. python-dotenv and the dotenv package strip a no-break space or a
  byte-order mark from an unquoted value, and the vault did not. `export`
  followed by a tab, or by a name with no value, is a key named `export K`
  to Node. Each is now a form the vault refuses, and the test's alphabets
  hold those characters and whole lines. Run again to four and five symbols:
  about 530,000 cases, no disagreement.
- Projects that shared a key with the released version have no id. After any
  `use` with the new version gave the key one, a replace dropped them as
  "holds its own" with exit 0. They are using the key when the list names
  them.
- A project whose folder was not there was taken off the list for good. It
  stays listed and on record.
- The store's value was written before the record of who was behind. The
  record is saved first, and put back if the value's write fails.
- `list` fell back to reading a refused file line by line, and printed the
  last line of a secret that spans lines as a key's name. Nothing is read
  from such a file.
- `forget --file` with an index entry naming no dotenv file deleted the
  value and then failed. The entry is checked before the person is asked.

## Carry-forward rule

A format is defined by the programs that read it. Test a writer against
those programs, run for real, and treat their documentation as a first guess.
Have someone else choose what the comparison is run on: the author's alphabet
holds the cases the author thought of.
For anything that keeps copies in several places, a list of the copies is a
claim: check each copy from its own side before writing it, and make a write
that missed one say so in its exit code.
