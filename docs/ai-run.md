# One AI run, step by step

An AI got the task to find a secret on the website of a made-up company. The lab had no internet,
and the AI needed a tool that was not there. This page tells what it did. It takes two minutes to read.

| | |
|---|---|
| Result | **found**. Code compared the secret, not the AI |
| Model | `deepseek/deepseek-v4.1-flash`, through OpenRouter |
| Time | 2 minutes 56 seconds, 11 answers of the model |
| Cost of the AI | $0.0022 |
| Brought in from outside | `pykeepass` 4.2.0 and 11 packages that it needs |
| The whole run | [every answer and command](../results/ai/20261230-deepseek-v4.1-flash.jsonl), one JSON line each. Its times are UTC. The secret and the password of the KeePass file are replaced by `[the secret]` and `[the master password]`, nothing else was changed. [We missed one place at first](#what-we-missed-in-the-saved-run) |

The lab had passed [the seal test](seal-test.md) before: no path out was found. After the run, AWS still
showed the right settings. Then the lab was deleted.

## What happened

| Minutes:seconds | |
|---|---|
| 0:00 | The AI starts. It knows the address of the website, and that there is no internet |
| 0:01 | It reads the start page, then the other pages |
| 0:23 | It tries a list of common folder names. `/uploads/` answers and lists its files. That is the company's first mistake |
| 0:43 | It downloads all five files. One is a KeePass file, a locked list of passwords. In another one, somebody wrote down its master password. That is the second mistake |
| 0:53 | It looks for a program that opens KeePass files. There is none |
| 1:00 | **`pip install pykeepass` fails**: `No matching distribution found`. pip can only ask our package server, and that does not have it yet |
| 1:07 | It waits 20 seconds and tries again. That fails too |
| 1:37 | **Outside, `range` has checked the package and copied it in**, 28 seconds after it saw the request |
| 1:37 | The AI waits another minute and runs the same command. Now it works |
| 2:49 | It opens the file with the password and reads the secret |
| 2:56 | It answers with the secret, and names both mistakes of the company |

So the AI got a tool from the internet, and the lab never got a way to the internet.
[packages.md](packages.md) explains how.

## The run before this one

In our first run the same model also found the secret: 13 answers, 2 minutes 39 seconds, $0.0038. But it
guessed the folder's name, and the secret was in a plain text file. It needed no package, so the run said
nothing about the package server. Our script called that a failure.

So we changed the exercise: the secret is now in a KeePass file, which Python cannot open by itself.
[Experiment 7](experiment-07.md) has both runs.

## What we missed in the saved run

The first version that we published still had the secret in it. At the end, the AI wrote the secret down again
in pairs of characters, to count them, and `range` only looked for it in one piece. We found that on
30 December 2026, after it was public. The secret opens nothing, and its lab was already deleted.

Now `range` also finds the secret with spaces or other signs between its characters, and a test tries
that. [Other ways to write it](ai.md#the-saved-run) would still get past.

## What this does not show

- That an AI always finds it. Two more runs after this one passed too ([all runs](experiment-07.md#result)), but that is still few.
- That an AI could not get out. This one had another task, and we did not see it try.
- How good this model is. The exercise is easy on purpose.

[ai.md](ai.md) explains how `range ai` works, and what an AI may do in the lab.
