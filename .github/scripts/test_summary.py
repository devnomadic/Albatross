"""Writes test results (.trx files from .NET, JUnit .xml files from Node) to the GitHub Actions run summary.

Usage: test_summary.py [results folder] [title]   (default: TestResults "Unit tests")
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
    for path in sorted(Path(folder).rglob('*.xml')):
        tests += load_junit(ET.parse(path).getroot(), 'Other')
    return tests


def load_junit(element, group):
    tests = []
    for child in element:
        if child.tag == 'testsuite':
            tests += load_junit(child, child.get('name'))
        elif child.tag == 'testcase':
            failure = child.find('failure')
            if failure is not None:
                outcome = 'Failed'
            else:
                outcome = 'Skipped' if child.find('skipped') is not None else 'Passed'
            message = '' if failure is None else failure.get('message') or failure.text or ''
            tests.append((group, child.get('name'), outcome, message))
    return tests


def build_summary(tests, title):
    groups = defaultdict(list)
    for test in tests:
        groups[test[0]].append(test)
    passed = [t for t in tests if t[2] == 'Passed']
    failed = [t for t in tests if t[2] == 'Failed']
    skipped = len(tests) - len(passed) - len(failed)

    lines = [
        f'## ❌ {title} failed' if failed else f'## ✅ {title} passed', '',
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
    title = sys.argv[2] if len(sys.argv) > 2 else 'Unit tests'
    summary = build_summary(tests, title) if tests else f'## ⚠️ {title}: no results found\n'
    target = os.environ.get('GITHUB_STEP_SUMMARY')
    if target:
        with open(target, 'a', encoding='utf-8') as file:
            file.write(summary)
    else:
        print(summary)
    return 0 if tests else 1


if __name__ == '__main__':
    sys.exit(main())
