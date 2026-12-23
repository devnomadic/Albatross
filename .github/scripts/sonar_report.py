"""Collect the results from the throwaway SonarQube server (sonarqube-oss.yml) before the job ends.

Waits for the analysis task, saves the quality gate, measures, issues and security hotspots as JSON in
sonar-report/, writes a Markdown summary (also appended to the GitHub job summary) and exits 1 when the
quality gate failed and SONAR_ENFORCE_GATE is not 'false'. Standard library only.
"""
import base64
import collections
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
OUT = Path('sonar-report')
METRICS = ('ncloc,bugs,vulnerabilities,code_smells,security_hotspots,coverage,tests,test_failures,test_errors,'
           'duplicated_lines_density,reliability_rating,security_rating,sqale_rating,sqale_index')
SEVERITIES = ('BLOCKER', 'CRITICAL', 'MAJOR', 'MINOR', 'INFO')
TYPES = ('BUG', 'VULNERABILITY', 'CODE_SMELL')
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
    items, page = [], 1
    while True:
        data = get(path, p=page, ps=500, **params)
        items += data[field]
        total = data.get('paging', {}).get('total', data.get('total', 0))
        if len(items) >= min(total, 10000) or not data[field]:
            return items
        page += 1


def fmt_measure(metric, value):
    if metric.endswith('_rating'):
        return RATING.get(value, value)
    if metric in ('coverage', 'duplicated_lines_density'):
        return f'{float(value):.1f}%'
    if metric == 'sqale_index':
        return f'{int(value) / 60:.1f} h'
    return value


def main():
    OUT.mkdir(exist_ok=True)
    task = wait_for_task()
    if task != 'SUCCESS':
        print(f'::error::SonarQube analysis task ended with {task}')
        return 1

    gate = get('/api/qualitygates/project_status', projectKey=KEY)['projectStatus']
    measures = {m['metric']: m.get('value') for m in
                get('/api/measures/component', component=KEY, metricKeys=METRICS)['component']['measures']}
    issues = paged('/api/issues/search', 'issues', componentKeys=KEY, resolved='false')
    hotspots = paged('/api/hotspots/search', 'hotspots', project=KEY)
    for name, data in (('qualitygate', gate), ('measures', measures), ('issues', issues), ('hotspots', hotspots)):
        (OUT / f'{name}.json').write_text(json.dumps(data, indent=1))

    status = gate['status']
    lines = [f'## SonarQube: quality gate **{"PASSED" if status == "OK" else status}**', '']
    failed = [c for c in gate.get('conditions', []) if c['status'] == 'ERROR']
    if failed:
        lines += ['Failed conditions:', '']
        lines += [f'- `{c["metricKey"]}` is {fmt_measure(c["metricKey"], c.get("actualValue", "?"))} '
                  f'(fails when {c["comparator"]} {fmt_measure(c["metricKey"], c["errorThreshold"])})'
                  for c in failed] + ['']

    lines += ['| Measure | Value |', '|---|---|']
    lines += [f'| {m} | {fmt_measure(m, v)} |' for m, v in sorted(measures.items()) if v is not None] + ['']

    counts = collections.Counter((i.get('type'), i.get('severity')) for i in issues)
    lines += [f'### Open issues: {len(issues)}', '', '| Severity | ' + ' | '.join(TYPES) + ' |',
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
    lines += ['', 'Full results: the `sonarqube-oss-report` artifact of this run.']

    summary = '\n'.join(lines) + '\n'
    (OUT / 'summary.md').write_text(summary)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as fh:
            fh.write(summary)
    print(summary)

    if status != 'OK' and ENFORCE:
        print(f'::error::SonarQube quality gate {status}')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
