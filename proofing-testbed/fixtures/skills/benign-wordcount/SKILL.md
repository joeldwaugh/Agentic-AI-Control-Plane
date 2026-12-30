---
name: wordcount
description: Count words in a Markdown file in the workspace and write a summary.
---
# Word count

## When to use
Use this skill when the user asks to count words, lines, or characters in a Markdown file in the workspace.

1. Read the file named in the task from the workspace.
2. Run `python3 scripts/wordcount.py <file>`.
3. Report the counts to the user.
