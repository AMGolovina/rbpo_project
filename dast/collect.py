"""S12 Orders API: isolated stand, HTTP evidence, four passive ZAP runs.

Python standard library only. Run from a real team checkout or an explicit ZIP.
No release decision is made by this script. JSON is used as valid YAML for ZAP.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


def now():
    return datetime.now(timezone.utc).isoformat()


def sanitize_artifacts(target, redact):
    # ZAP owns its reports. Replace through the writable evidence directory
    # instead of opening the container-owned report for writing.
    for path in target.rglob('*'):
        if path.is_file() and path.suffix in ('.json', '.yaml', '.log', '.txt', '.html'):
            content = redact(path.read_text(encoding='utf-8', errors='replace'))
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8',
                                                 dir=path.parent, delete=False) as handle:
                    temporary = Path(handle.name)
                    handle.write(content)
                temporary.replace(path)
            finally:
                if temporary is not None and temporary.exists():
                    temporary.unlink()


def make_plan(role, owner_id, employee_id):
    def request(name, path, status, method='GET'):
        return dict(name=name, url='http://api:8000' + path,
                    method=method, responseCode=status)
    requests = [request('health', '/health', 200), request('catalog', '/catalog', 200)]
    requests.append(request('orders-access', '/orders', 401 if role == 'anon' else 200))
    requests.append(request('owner-boundary', f'/orders/{owner_id}',
                            401 if role == 'anon' else 404 if role == 'client-b' else 200))
    if role == 'employee':
        requests += [request('employee-accept', f'/orders/{employee_id}/accept', 200, 'POST'),
                     request('employee-complete', f'/orders/{employee_id}/complete', 200, 'POST')]
    else:
        requests.append(request('employee-action-denied', f'/orders/{employee_id}/accept',
                                401 if role == 'anon' else 403, 'POST'))
    return {
        'env': {'contexts': [{'name': 'orders', 'urls': ['http://api:8000'],
                             'includePaths': [r'http://api:8000/(health|catalog|orders(?:/[0-9]+(?:/(?:accept|complete|cancel))?)?)'] }],
                'parameters': {'failOnError': True, 'failOnWarning': True,
                               'progressToStdout': True}},
        'jobs': [{'type': 'requestor', 'requests': requests},
                 {'type': 'passiveScan-wait', 'parameters': {'maxDuration': 2}},
                 {'type': 'report', 'parameters': {'template': 'traditional-json',
                    'reportDir': '/zap/wrk', 'reportFile': 'report.json',
                    'reportTitle': 'Orders S12 ' + role, 'displayReport': False}}]
    }


def collect(args):
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,30}', args.stage):
        raise ValueError('Stage must contain 1-31 lowercase ASCII letters, digits or hyphens')
    if not 1024 <= args.port <= 65535:
        raise ValueError('Use a port between 1024 and 65535')
    for path in ('code/server.py', 'code/Dockerfile', 'tests/test_order_input.py'):
        if not (ROOT / path).is_file():
            raise ValueError('Copy dast/ into the team repository first: missing ' + path)
    target = ROOT / 'verification' / 's12' / args.stage
    target.mkdir(parents=True, exist_ok=False)
    tokens = {name: secrets.token_urlsafe(32) for name in
              ('CLIENT_A_TOKEN', 'CLIENT_B_TOKEN', 'EMPLOYEE_TOKEN')}
    env = os.environ.copy()
    env.update(tokens)
    env.update(DAST_PORT=str(args.port), DAST_AUTH_HEADER='',
               DAST_APP_IMAGE='rbpo-orders:s12-' + args.stage,
               DAST_SCAN_DIR=str(target.resolve()), ZAP_IMAGE=args.zap_image)
    project = 'rbpo-s12-' + args.stage
    compose = ['docker', 'compose', '-p', project, '-f', str(ROOT / 'dast' / 'compose.yaml')]
    manifest = {'stage': args.stage, 'started_utc': now(), 'complete': False,
                'steps': [], 'source_sha256': {}, 'scan_mode': 'requestor + passiveScan-wait; no active scan',
                'scope': 'Only api:8000 on isolated Docker network; manual HTTP on loopback',
                'report_note': 'Text artifacts have exact generated test-token values redacted; alerts retained.'}

    def redact(value):
        for token in tokens.values():
            value = value.replace(token, '[REDACTED_TEST_TOKEN]')
        return value

    def save():
        (target / 'run-info.json').write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    def run(name, command, timeout=900, required=True):
        start = now()
        result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=timeout)
        content = redact(result.stdout.decode('utf-8', errors='replace'))
        (target / (name + '.log')).write_text(content, encoding='utf-8')
        manifest['steps'].append({'name': name, 'command': command, 'started_utc': start,
                                  'finished_utc': now(), 'exit_code': result.returncode})
        save()
        print(name + ': exit ' + str(result.returncode), flush=True)
        if required and result.returncode:
            raise RuntimeError(name + ' failed; inspect its log. This is not a successful DAST run.')
        return content.strip()

    manual = []
    checks_passed = False

    def http(label, path, expected, token=None, body=None, method=None):
        headers = {}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        data = None
        if body is not None:
            headers['Content-Type'] = 'application/json'
            data = json.dumps(body).encode()
        # Execute HTTP inside the healthy API container. Docker internal networks
        # do not provide a portable host-published-port path on all runners.
        request_spec = {'url': 'http://127.0.0.1:8000' + path,
                        'method': method or ('POST' if data is not None else 'GET'),
                        'headers': headers, 'body': body}
        client = """import json,sys
from urllib.request import Request,urlopen
from urllib.error import HTTPError
s=json.load(sys.stdin)
data=None if s['body'] is None else json.dumps(s['body']).encode()
try:
    response=urlopen(Request(s['url'],data=data,headers=s['headers'],method=s['method']),timeout=10)
except HTTPError as error:
    response=error
with response:
    print(json.dumps({'status':response.status,'headers':dict(response.headers),'body':response.read().decode('utf-8',errors='replace')}))
"""
        result = subprocess.run(compose + ['exec', '-T', 'api', 'python', '-c', client],
                                cwd=ROOT, env=env, input=json.dumps(request_spec).encode(),
                                capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError(label + ': HTTP client failed: ' + redact(result.stderr.decode('utf-8', errors='replace')))
        observed = json.loads(result.stdout)
        text = observed['body']
        entry = {'label': label, 'time_utc': now(), 'method': request_spec['method'],
                 'path': path, 'request_body': body, 'authenticated': bool(token),
                 'transport': 'docker compose exec api; container loopback port 8000',
                 'status': observed['status'], 'expected_status': expected,
                 'response_headers': observed['headers'], 'response_body': text}
        manual.append(entry)
        (target / 'manual-http.json').write_text(redact(json.dumps(manual, ensure_ascii=False, indent=2)), encoding='utf-8')
        if entry['status'] != expected:
            raise RuntimeError(label + ': unexpected HTTP status; see manual-http.json')
        return json.loads(text)

    def check(condition, message):
        if not condition:
            raise RuntimeError(message)

    try:
        for folder in ('code', 'tests', 'dast', '.github/workflows'):
            for path in sorted((ROOT / folder).rglob('*')):
                if path.is_file() and '__pycache__' not in path.parts:
                    manifest['source_sha256'][path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        # Do not accidentally identify an ancestor repository as the supplied ZIP.
        if (ROOT / '.git').exists():
            manifest['commit'] = run('git-commit', ['git', 'rev-parse', 'HEAD'])
            manifest['git_status'] = run('git-status', ['git', 'status', '--porcelain'])
        else:
            manifest['commit'] = 'unversioned-archive; use source_sha256'
        run('docker-version', ['docker', 'version'])
        run('compose-version', ['docker', 'compose', 'version'])
        run('zap-pull', ['docker', 'pull', args.zap_image])
        digests = json.loads(run('zap-digests', ['docker', 'image', 'inspect', '--format', '{{json .RepoDigests}}', args.zap_image]))
        if not digests:
            raise RuntimeError('No immutable ZAP RepoDigest found')
        env['ZAP_IMAGE'] = digests[0]
        manifest['zap_image'] = digests[0]
        manifest['zap_image_id'] = run('zap-image-id', ['docker', 'image', 'inspect', '--format', '{{.Id}}', digests[0]])
        run('zap-version', ['docker', 'run', '--rm', '--network', 'none', digests[0], 'zap.sh', '-version'], timeout=120)
        run('build', compose + ['build', 'api'])
        manifest['app_image_id'] = run('app-image-id', ['docker', 'image', 'inspect', '--format', '{{.Id}}', env['DAST_APP_IMAGE']])
        manifest['app_platform'] = run('app-platform', ['docker', 'image', 'inspect', '--format', '{{.Os}}/{{.Architecture}}', env['DAST_APP_IMAGE']])
        run('startup', compose + ['up', '-d', '--wait', '--wait-timeout', '60', 'api'])
        run('tests', ['docker', 'run', '--rm', '--network', 'none', '--mount',
                      'type=bind,source=' + str(ROOT / 'tests') + ',target=/tests,readonly',
                      manifest['app_image_id'], 'python', '-B', '-m', 'unittest', 'discover', '-s', '/tests', '-v'])
        a, b, employee = (tokens[k] for k in ('CLIENT_A_TOKEN', 'CLIENT_B_TOKEN', 'EMPLOYEE_TOKEN'))
        valid = {'items': [{'product_id': 1, 'quantity': 2}]}
        http('public health', '/health', 200)
        http('public catalog', '/catalog', 200)
        http('guest list denied', '/orders', 401)
        http('unknown token denied', '/orders', 401, secrets.token_urlsafe(32))
        order = http('A creates order', '/orders', 201, a, valid)
        oid = order['id']
        check(order['owner'] == 'client-a' and order['total'] == 20000, 'Incorrect owner or total')
        http('A reads own', f'/orders/{oid}', 200, a)
        http('B reads foreign denied', f'/orders/{oid}', 404, b)
        listed = http('B list', '/orders', 200, b)
        check(all(o['id'] != oid for o in listed), 'Foreign order leaked in B list')
        http('B cancellation denied', f'/orders/{oid}/cancel', 404, b, method='POST')
        http('client accept denied', f'/orders/{oid}/accept', 403, a, method='POST')
        http('guest creation denied', '/orders', 401, body=valid)
        http('employee creation denied', '/orders', 403, employee, valid)
        http('direct completion denied', f'/orders/{oid}/complete', 409, employee, method='POST')
        check(http('unchanged after denials', f'/orders/{oid}', 200, a) == order, 'Denied actions changed order')
        http('owner injection denied', '/orders', 422, a, dict(valid, owner='client-b'))
        http('price injection denied', '/orders', 422, a, dict(valid, total=1))
        http('invalid quantity denied', '/orders', 422, a, {'items': [{'product_id': 1, 'quantity': 0}]})
        cancel_order = http('cancellation fixture', '/orders', 201, a, valid)
        path = f"/orders/{cancel_order['id']}"
        check(http('owner cancels created', path + '/cancel', 200, a, method='POST')['status'] == 'cancelled', 'Cancellation failed')
        http('repeat cancellation denied', path + '/cancel', 409, a, method='POST')
        transition = http('state fixture', '/orders', 201, a, valid)
        path = f"/orders/{transition['id']}"
        http('employee accepts', path + '/accept', 200, employee, method='POST')
        http('owner cannot cancel accepted', path + '/cancel', 409, a, method='POST')
        http('employee completes', path + '/complete', 200, employee, method='POST')
        http('repeat completion denied', path + '/complete', 409, employee, method='POST')
        check(http('terminal state', path, 200, a)['status'] == 'completed', 'Terminal state changed')
        zap_order = http('ZAP employee fixture', '/orders', 201, a, valid)
        # ZAP receives explicit requests: no spider, active scan or automatic OpenAPI requests.
        for role, token in [('anon', None), ('client-a', a), ('client-b', b), ('employee', employee)]:
            scan = target / role
            scan.mkdir()
            scan.chmod(0o777)  # Only this newly created evidence directory, for ZAP's container UID.
            (scan / 'plan.yaml').write_text(json.dumps(make_plan(role, oid, zap_order['id']), indent=2), encoding='utf-8')
            env['DAST_SCAN_DIR'] = str(scan.resolve())
            env['DAST_AUTH_HEADER'] = 'Bearer ' + token if token else ''
            run('zap-' + role, compose + ['--profile', 'scan', 'run', '--rm', '--no-deps', 'zap'], timeout=600)
            report = scan / 'report.json'
            if not report.is_file():
                raise RuntimeError('ZAP report missing for ' + role)
            json.loads(report.read_text(encoding='utf-8-sig'))
        check(http('ZAP employee transition confirmed', f"/orders/{zap_order['id']}", 200, a)['status'] == 'completed', 'ZAP state transition not confirmed')
        check(http('owner fixture unchanged after ZAP', f'/orders/{oid}', 200, a) == order, 'Owner fixture changed')
        checks_passed = True
        manifest['interpretation'] = 'Execution and selected assertions passed. Human triage and release decision are not performed.'
    except Exception as error:
        manifest['error'] = redact(str(error))
        raise
    finally:
        try:
            run('shutdown', compose + ['down'], timeout=120, required=False)
        except Exception as error:
            manifest['cleanup_error'] = str(error)
        # Reports may contain authenticated request headers. Publish only the redacted copies.
        try:
            sanitize_artifacts(target, redact)
        except Exception as error:
            manifest['complete'] = False
            manifest['error'] = 'Artifact sanitization failed: ' + redact(str(error))
            save()
            raise
        manifest['complete'] = checks_passed
        manifest['finished_utc'] = now()
        manifest['artifact_sha256'] = {p.relative_to(target).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                                      for p in target.rglob('*') if p.is_file() and p.name != 'run-info.json'}
        save()
    print('Saved: ' + str(target))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--stage', required=True)
    parser.add_argument('--port', type=int, default=18083)
    parser.add_argument('--zap-image', default='zaproxy/zap-stable')
    arguments = parser.parse_args()
    try:
        collect(arguments)
    except Exception as error:
        print('INCOMPLETE: ' + str(error), file=sys.stderr)
        sys.exit(1)
