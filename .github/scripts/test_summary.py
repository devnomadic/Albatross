"""Writes the unit test results (.trx files) to the GitHub Actions run summary.

Usage: test_summary.py [results folder]   (default: TestResults)
"""
import html
import os
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

NS = {'t': 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010'}
MAX_MESSAGE = 1500


def load(folder):
    """Returns (class name, test name, outcome, error message) for every test."""
    tests = []
    for path in sorted(Path(folder).rglob('*.trx')):
        root = ET.parse(path).getroot()
        classes = {
            test.get('id'): test.find('t:TestMethod', NS).get('className')
            for test in root.iterfind('t:TestDefinitions/t:UnitTest', NS)
        }
        for result in root.iterfind('t:Results/t:UnitTestResult', NS):
            class_name = classes.get(result.get('testId'), 'Unknown').split('.')[-1]
            message = result.findtext('t:Output/t:ErrorInfo/t:Message', '', NS)
            tests.append((class_name, result.get('testName'), result.get('outcome'), message))
    return tests


def build_summary(tests):
    groups = defaultdict(list)
    for test in tests:
        groups[test[0]].append(test)
    passed = [t for t in tests if t[2] == 'Passed']
    failed = [t for t in tests if t[2] == 'Failed']
    skipped = len(tests) - len(passed) - len(failed)

    lines = [
        '## ' + ('❌ Unit tests failed' if failed else '✅ Unit tests passed'), '',
        '| Total | Passed | Failed | Skipped |', '|---:|---:|---:|---:|',
        f'| {len(tests)} | {len(passed)} | {len(failed)} | {skipped} |', '',
    ]
    if failed:
        lines += ['### Failed tests', '']
        for _, name, _, message in failed:
            lines += [f'<p><code>{html.escape(name)}</code></p>',
                      f'<pre>{html.escape(message[:MAX_MESSAGE])}</pre>', '']

    lines += ['### All tests', '']
    icons = {'Passed': '✅', 'Failed': '❌'}
    for class_name, group in sorted(groups.items()):
        ok = sum(t[2] == 'Passed' for t in group)
        lines.append(f'<details><summary>{html.escape(class_name)}: {ok} of {len(group)} passed</summary><ul>')
        lines += [f'<li>{icons.get(outcome, "⏭️")} <code>{html.escape(name)}</code></li>'
                  for _, name, outcome, _ in sorted(group, key=lambda t: t[1])]
        lines += ['</ul></details>', '']
    return '\n'.join(lines) + '\n'


def main():
    tests = load(sys.argv[1] if len(sys.argv) > 1 else 'TestResults')
    summary = build_summary(tests) if tests else '## ⚠️ No unit test results found\n'
    target = os.environ.get('GITHUB_STEP_SUMMARY')
    if target:
        with open(target, 'a', encoding='utf-8') as file:
            file.write(summary)
    else:
        print(summary)
    return 0 if tests else 1


if __name__ == '__main__':
    sys.exit(main())
