---
name: vault
description: Save, replace, link and use API keys without the agent seeing them. Use when the person types /vault, asks to store or change a key or token, asks which keys a project needs, or wants a command run with a key.
---

# vault

The value goes from the person to the project's `.env` through a window
the agent never reads. The vault prints a key's name, length and a short
fingerprint, never its value. Its index (`.substrate/vault-index.json`)
records what each key is for and is safe to read.

## Rules

- Never ask the person to paste a key into the chat. If they already did,
  say it is now in the conversation and suggest `vault replace` with a new
  key from the provider.
- Never read `.env` files or `~/.agent-substrate/vault/`. Use the commands
  below; they answer without showing a value.
- Name keys the way the code reads them (`STRIPE_SECRET_KEY`). Run
  `./manage.sh vault check` first when unsure.
- `forget` deletes a value; the person allows it in a window. Run it only when
  they asked for the key to be deleted. It deletes the copy on this machine:
  tell the person to cancel the key with the service that issued it too.
- `replace` and `forget` act on the file the key was saved to. Pass `--file`
  only to move a key or when the vault asks which file.

## Commands

| The person says | Run |
|---|---|
| /vault add Stripe test key | `./manage.sh vault add STRIPE_TEST_KEY --service Stripe --env test --host api.stripe.com` |
| new key for X | `./manage.sh vault replace X` |
| use my OpenAI key here too | `./manage.sh vault use OPENAI_API_KEY` (a key saved with `--shared`; the person allows it in a window) |
| this key is for billing | `./manage.sh vault link X --used-by billing` (`--unlink-...` removes) |
| which keys do we have | `./manage.sh vault list` (`--shared` for the home folder's store) |
| which keys are missing | `./manage.sh vault check` |
| where is X used | `./manage.sh vault where X` |
| run the tests with the key | `./manage.sh vault run X -- npm test` |
| delete X | `./manage.sh vault forget X` (the person allows it in a window) |

`--shared` also keeps the key in the home folder's store, so another project
can `use` it and one `replace` updates every project that uses it. If the
store already has a key of that name, `add --shared` is refused: run `use`.

## When the command exits 4

A shared key was replaced in some projects and not in others. The output
names each one that was not updated or was left alone, and why. Tell the
person which projects still hold the old value; `./manage.sh vault use NAME`
run in such a project brings it up to date. Do not report the key as rotated.
A project whose folder is not there stays listed; if the person says it is
gone for good, `./manage.sh vault link NAME --shared --unlink-project PATH`
takes it off the list.

## When the vault refuses a value or a file

Some values cannot be written so that every dotenv reader gets them back
unchanged (one holding `${`, or mixing quotes, backslashes and `#`). The
vault refuses them and saves nothing: say so, and suggest a key without
those characters. It also leaves a dotenv file alone when a line in it is in
a form readers disagree on, and names the line: the person fixes the line,
or the key goes to another file with `--file .env.local`.

## When the command exits 3

There was nowhere to ask: no window on this machine, or a cloud session.
Pass on the command it printed; the person runs it in their own terminal,
where the typing is hidden. In a Claude Code cloud session, a key sent to
one website belongs in the environment's network secrets (the credential
form), then `vault link` records what it is for.

## Using a key

The app reads `.env` itself (a dotenv library, `node --env-file=.env`), or
`vault run` hands the named keys to one command and masks them in what it
prints. Give it only a command you would trust with the key: the command can
still send the key anywhere, as an app reading `.env` can, and a value of
fewer than 4 characters is not masked at all. `run` refuses
shells, printers, wrappers (`sudo`, `npx`) and code given on the command line
or stdin; start the program itself, with its code in a file.

## Other systems

On Windows without Git Bash or WSL, run `python scripts/vault.py ...` with
the same arguments. The window is PowerShell's on Windows and WSL, a dialog
on macOS, and zenity or kdialog on a Linux desktop.
