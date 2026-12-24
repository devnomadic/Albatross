"""Collect the results from the throwaway SonarQube server (sonarqube-oss.yml) before the job ends.

Waits for the analysis task, saves the quality gate, measures, issues and security hotspots as JSON in
sonar-report/, exports every issue as issues.csv and issues.md, writes a Markdown summary (also appended to
the GitHub job summary, together with the full issue list) and exits 1 when the quality gate failed and
SONAR_ENFORCE_GATE is not 'false'. Standard library only.
"""
import base64
import collections
import csv
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

HOST = os.environ.get('SONAR_HOST_URL', 'http://localhost:9000').rstrip('/')
TOKEN = os.environ['SONAR_TOKEN']
KEY = os.environ['SONAR_PROJECT_KEY']
ENFORCE = os.environ.get('SONAR_ENFORCE_GATE', 'true').lower() != 'false'
TASK_FILE = Path('.sonarqube/out/.sonar/report-task.txt')  # where the SonarScanner for .NET leaves the task id
EXTRA = Path('extra-checks')  # results of the tools that cover what the free edition has no rules for
OUT = Path('sonar-report')
METRICS = ('ncloc,bugs,vulnerabilities,code_smells,security_hotspots,coverage,tests,test_failures,test_errors,'
           'duplicated_lines_density,reliability_rating,security_rating,sqale_rating,sqale_index')
SEVERITIES = ('BLOCKER', 'CRITICAL', 'MAJOR', 'MINOR', 'INFO')
TYPES = ('BUG', 'VULNERABILITY', 'CODE_SMELL')
ISSUE_FIELDS = ('severity', 'type', 'file', 'line', 'message', 'rule', 'effort')
MAX_RESULTS = 10_000  # the search API never returns more than this
MAX_SUMMARY_BYTES = 1_000_000  # GitHub drops a step's whole summary when it is over 1 MiB
RATING = {'1.0': 'A', '2.0': 'B', '3.0': 'C', '4.0': 'D', '5.0': 'E', '1': 'A', '2': 'B', '3': 'C', '4': 'D', '5': 'E'}


def get(path, **params):
    url = f'{HOST}{path}?{urllib.parse.urlencode(params)}'
    req = urllib.request.Request(url, headers={
        'Authorization': 'Basic ' + base64.b64encode(f'{TOKEN}:'.encode()).decode()})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def wait_for_task():
    props = dict(line.split('=', 1) for line in TASK_FILE.read_text().splitlines() if '=' in line)
    task_id = props['ceTaskId']
    for _ in range(120):
        status = get('/api/ce/task', id=task_id)['task']['status']
        if status in ('SUCCESS', 'FAILED', 'CANCELED'):
            return status
        time.sleep(5)
    return 'TIMEOUT'


def paged(path, field, **params):
    """Return the results and how many the server has in total, which is more when MAX_RESULTS cuts them off."""
    items, page = [], 1
    while True:
        data = get(path, p=page, ps=500, **params)
        items += data[field]
        total = data.get('paging', {}).get('total', data.get('total', 0))
        if len(items) >= min(total, MAX_RESULTS) or not data[field]:
            return items, max(total, len(items))
        page += 1


def fmt_measure(metric, value):
    if metric.endswith('_rating'):
        return RATING.get(value, value)
    if metric in ('coverage', 'duplicated_lines_density'):
        return f'{float(value):.1f}%'
    if metric == 'sqale_index':
        return f'{int(value) / 60:.1f} h'
    return value


def load_extra(name, parse):
    try:
        return parse(json.loads((EXTRA / name).read_text(encoding='utf-8')))
    except (OSError, ValueError, KeyError, IndexError, TypeError) as err:
        print(f'::warning::{name} could not be read, its checks are missing from the report: {err!r}')
        return []


def extra_issue(kind, severity, file, line, message, rule):
    return {'type': kind, 'severity': severity, 'component': f'{KEY}:{file.removeprefix("./")}', 'line': line,
            'message': message, 'rule': rule}


def zizmor_issues(data):
    severity = {'error': 'CRITICAL', 'warning': 'MAJOR'}
    issues = []
    for r in data['runs'][0]['results']:
        place = r['locations'][0]['physicalLocation']
        issues.append(extra_issue('VULNERABILITY', severity.get(r.get('level'), 'MINOR'), place['artifactLocation']['uri'],
                                  place['region']['startLine'], r['message']['text'], r['ruleId']))
    return issues


def shellcheck_issues(data):
    severity = {'error': 'CRITICAL', 'warning': 'MAJOR', 'info': 'MINOR'}
    return [extra_issue('BUG' if c['level'] == 'error' else 'CODE_SMELL', severity.get(c['level'], 'INFO'), c['file'],
                        c['line'], c['message'], f'shellcheck:SC{c["code"]}') for c in data['comments']]


def md_cell(value):
    return ' '.join(str(value).split()).replace('|', '\\|').replace('<', '&lt;')


def issue_tables(rows, heading):
    """Markdown tables of the issues, one per file, in line order."""
    by_file = collections.defaultdict(list)
    for row in sorted(rows, key=lambda r: (r['file'], r['line'] or 0)):
        by_file[row['file']].append(row)
    columns = ('line', 'severity', 'type', 'message', 'rule', 'effort')
    lines = []
    for file, file_rows in by_file.items():
        lines += [f'{heading} `{file}` ({len(file_rows)})', '', '| ' + ' | '.join(c.capitalize() for c in columns) + ' |',
                  '|---' * len(columns) + '|']
        lines += ['| ' + ' | '.join(md_cell(r[c]) for c in columns) + ' |' for r in file_rows] + ['']
    return lines


def export_issues(issues, note):
    """Write the issues to issues.csv (worst first) and issues.md (grouped by file) and return the rows."""
    rank = {s: n for n, s in enumerate(SEVERITIES)}
    rows = [{**{f: i.get(f, '') for f in ISSUE_FIELDS}, 'file': i['component'].split(':', 1)[-1]} for i in issues]

    rows.sort(key=lambda r: (rank.get(r['severity'], 9), r['file'], r['line'] or 0))
    # utf-8-sig: without the byte order mark Excel misreads non-ASCII characters
    with open(OUT / 'issues.csv', 'w', newline='', encoding='utf-8-sig') as fh:
        writer = csv.DictWriter(fh, ISSUE_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    lines = [f'# SonarQube issues: {len(rows)}', '', *note, *issue_tables(rows, '##')]
    (OUT / 'issues.md').write_text('\n'.join(lines), encoding='utf-8')
    return rows


def main():
    OUT.mkdir(exist_ok=True)
    task = wait_for_task()
    if task != 'SUCCESS':
        print(f'::error::SonarQube analysis task ended with {task}')
        return 1

    gate = get('/api/qualitygates/project_status', projectKey=KEY)['projectStatus']
    measures = {m['metric']: m.get('value') for m in
                get('/api/measures/component', component=KEY, metricKeys=METRICS)['component']['measures']}
    issues, sonar_total = paged('/api/issues/search', 'issues', componentKeys=KEY, resolved='false')
    sonar_missing = sonar_total - len(issues)
    workflows = load_extra('zizmor.sarif', zizmor_issues)
    scripts = load_extra('shellcheck.json', shellcheck_issues)
    issues += workflows + scripts
    hotspots, hotspot_total = paged('/api/hotspots/search', 'hotspots', project=KEY)
    note = []
    if sonar_missing or hotspot_total > len(hotspots):
        text = (f'This report is incomplete. SonarQube returns at most {MAX_RESULTS} results: {sonar_missing} of '
                f'{sonar_total} issues and {hotspot_total - len(hotspots)} of {hotspot_total} hotspots are missing.')
        print(f'::warning::{text}')
        note = [f'**{text}**', '']
    for name, data in (('qualitygate', gate), ('measures', measures), ('issues', issues), ('hotspots', hotspots)):
        (OUT / f'{name}.json').write_text(json.dumps(data, indent=1))
    rows = export_issues(issues, note)

    status = gate['status']
    lines = [f'## SonarQube: quality gate **{"PASSED" if status == "OK" else status}**', '', *note]
    failed = [c for c in gate.get('conditions', []) if c['status'] == 'ERROR']
    if failed:
        lines += ['Failed conditions:', '']
        lines += [f'- `{c["metricKey"]}` is {fmt_measure(c["metricKey"], c.get("actualValue", "?"))} '
                  f'(fails when {c["comparator"]} {fmt_measure(c["metricKey"], c["errorThreshold"])})'
                  for c in failed] + ['']

    lines += ['| Measure | Value |', '|---|---|']
    lines += [f'| {m} | {fmt_measure(m, v)} |' for m, v in sorted(measures.items()) if v is not None] + ['']

    counts = collections.Counter((i.get('type'), i.get('severity')) for i in issues)
    lines += [f'### Open issues: {len(issues) + sonar_missing}', '',
              f'SonarQube {sonar_total}, workflows (zizmor) {len(workflows)}, shell scripts (shellcheck) {len(scripts)}. '
              'Only the SonarQube ones count towards the quality gate.', '', '| Severity | ' + ' | '.join(TYPES) + ' |',
              '|---|' + '---|' * len(TYPES)]
    lines += [f'| {s} | ' + ' | '.join(str(counts[(t, s)]) for t in TYPES) + ' |' for s in SEVERITIES] + ['']

    by_file = collections.Counter(i['component'].split(':', 1)[-1] for i in issues)
    by_rule = collections.Counter(i['rule'] for i in issues)
    lines += ['**Files with most issues:** ' + ', '.join(f'`{f}` ({n})' for f, n in by_file.most_common(10)), '',
              '**Most frequent rules:** ' + ', '.join(f'`{r}` ({n})' for r, n in by_rule.most_common(10)), '',
              f'**Security hotspots to review:** {sum(h.get("status") == "TO_REVIEW" for h in hotspots)}', '']

    rank = {s: n for n, s in enumerate(SEVERITIES)}
    worst = sorted((i for i in issues if i.get('type') != 'CODE_SMELL' or i.get('severity') in ('BLOCKER', 'CRITICAL')),
                   key=lambda i: (rank.get(i.get('severity'), 9), i['component'], i.get('line', 0)))[:50]
    if worst:
        lines += ['### Bugs, vulnerabilities and critical smells (first 50)', '']
        lines += [f'- **{i.get("severity")}** {i.get("type")} `{i["component"].split(":", 1)[-1]}:{i.get("line", "")}` '
                  f'{i["message"]} ({i["rule"]})' for i in worst]
    lines += ['', f'{"The first" if sonar_missing else "All"} {len(rows)} issues: `issues.csv` and `issues.md` in the `sonarqube-oss-report` artifact '
              'of this run.']

    summary = '\n'.join(lines) + '\n'
    (OUT / 'summary.md').write_text(summary, encoding='utf-8')
    print(summary)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        # The job summary also gets the full list, collapsed, unless that would push it over GitHub's limit
        full_list = '\n'.join(['', '<details>', f'<summary>Show {"the first" if sonar_missing else "all"} {len(rows)} issues by file</summary>', '',
                               *issue_tables(rows, '####'), '</details>', ''])
        if rows and len((summary + full_list).encode()) <= MAX_SUMMARY_BYTES:
            summary += full_list
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as fh:
            fh.write(summary)

    if status != 'OK' and ENFORCE:
        print(f'::error::SonarQube quality gate {status}')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
