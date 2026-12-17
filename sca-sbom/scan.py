"""Collect real S09/S11 evidence with Docker; Python stdlib only on the host."""
import argparse
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = {
    'semgrep': 'semgrep/semgrep:1.175.0@sha256:b94b53d02fd4a022f9eac4e2af1380f5c3c4c21400e79d3336bdff1d1db5e796',
    'gitleaks': 'zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f',
    'syft': 'anchore/syft:v1.57.1@sha256:03215d0e98b661d0ecbc8575dbc14d65be1743b5de5df6410aecb7e80f95b060',
    'trivy': 'aquasec/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb',
}


def now():
    return datetime.now(timezone.utc).isoformat()


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, encoding='utf-8').strip()


def collect(stage, image, destination):
    target = ROOT / destination / stage
    target.mkdir(parents=True, exist_ok=True)
    if (target / 'run-info.json').exists():
        raise SystemExit(f'Refusing to overwrite evidence: {target}')
    manifest = {
        'started_utc': now(), 'stage': stage, 'commit': output('git', 'rev-parse', 'HEAD'),
        'git_status': output('git', 'status', '--porcelain'),
        'history_shallow': output('git', 'rev-parse', '--is-shallow-repository'),
        'history_refs': output('git', 'show-ref', '--heads', '--tags'),
        'history_refs_scope': 'branch/tag metadata only; gitleaks still scans --all --full-history',
        'image_tag': image, 'tools': {}, 'steps': [], 'sha256': {},
    }
    for folder in ('code', 'tests', 'sast-secrets', 'sca-sbom', '.github/workflows'):
        for path in sorted((ROOT / folder).rglob('*')):
            if path.is_file() and path.suffix in ('.py', '.yml', '.yaml', '.txt', '') and '__pycache__' not in path.parts:
                manifest['sha256'][path.relative_to(ROOT).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()

    def save():
        (target / 'run-info.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')

    def run(name, args, allowed=(0,), json_report=False):
        print(f'{stage}: {name}', flush=True)
        started = now()
        result = subprocess.run(args, cwd=ROOT, capture_output=True)
        # Gitleaks uses --redact=100 for both logs and JSON. No environment is captured.
        (target / f'{name}.log').write_bytes(result.stderr if json_report else result.stdout + result.stderr)
        if json_report and result.stdout:
            (target / f'{name}.json').write_bytes(result.stdout)
        manifest['steps'].append({'name': name, 'command': args, 'started_utc': started,
                                  'finished_utc': now(), 'exit_code': result.returncode,
                                  'execution_ok': result.returncode in allowed})
        save()
        return result

    def docker(tool, *args, workdir='/src', network=True):
        command = ['docker', 'run', '--rm']
        if not network:
            command += ['--network', 'none']
        command += ['--env', 'GIT_CONFIG_COUNT=1', '--env', 'GIT_CONFIG_KEY_0=safe.directory',
                    '--env', 'GIT_CONFIG_VALUE_0=/src']
        if tool == 'gitleaks':
            command += ['--env', 'GITLEAKS_CONFIG_TOML=[extend]\nuseDefault = true\n[[allowlists]]\ndescription = "Generated scanner output; source and history remain in scope"\npaths = ["(^|/)(evidence|verification)/"]\n']
        return command + ['--mount', f'type=bind,source={ROOT},target=/src,readonly',
                          '--workdir', workdir, TOOLS[tool], *args]

    for name, reference in TOOLS.items():
        info = json.loads(output('docker', 'image', 'inspect', reference))[0]
        manifest['tools'][name] = {'reference': reference, 'id': info['Id'], 'digests': info['RepoDigests']}
    info = json.loads(output('docker', 'image', 'inspect', image))[0]
    manifest['image_id'] = info['Id']
    manifest['image_platform'] = f"{info['Os']}/{info['Architecture']}"
    manifest['image_user'] = info['Config'].get('User', '')
    save()
    run('semgrep', docker('semgrep', 'semgrep', 'scan', '--config', 'sast-secrets/sast-rules.yml',
                         '--metrics=off', '--disable-version-check', '--json', 'code', network=False), json_report=True)
    for mode in ('dir', 'git'):
        run(f'gitleaks-{mode}', docker('gitleaks', mode, '/src', '--redact=100',
                                     '--no-banner', '--exit-code=10', '--report-format=json',
                                     '--report-path=-',
                                     *(['--log-opts=--all --full-history'] if mode == 'git' else []),
                                     network=False), allowed=(0, 10), json_report=True)
    run('tests', ['docker', 'run', '--rm', '--network', 'none', '--mount',
                  f'type=bind,source={ROOT / "tests"},target=/tests,readonly', image,
                  'python', '-B', '-m', 'unittest', 'discover', '-s', '/tests', '-v'])
    run('pip-inspect', ['docker', 'run', '--rm', '--network', 'none', image,
                        'python', '-m', 'pip', 'inspect', '--local'], json_report=True)
    run('runtime', ['docker', 'run', '--rm', '--network', 'none', image, 'python', '-c',
                    'import json,os,sqlite3,sys; print(json.dumps({"uid":os.getuid(),"python":sys.version,"sqlite":sqlite3.sqlite_version}))'], json_report=True)
    archive = target / 'image.tar'
    result = run('export-image', ['docker', 'save', '--output', str(archive), image])
    if result.returncode == 0:
        mounted = ['docker', 'run', '--rm', '--mount', f'type=bind,source={target},target=/reports,readonly']
        run('image.cdx', mounted + [TOOLS['syft'], 'scan', 'docker-archive:/reports/image.tar',
                                    '-o', 'cyclonedx-json'], json_report=True)
        trivy = ['docker', 'run', '--rm', '--mount', f'type=bind,source={ROOT},target=/src,readonly',
                 '--mount', f'type=bind,source={target},target=/reports,readonly',
                 '--mount', 'type=volume,source=rbpo-trivy-cache,target=/root/.cache/trivy', TOOLS['trivy']]
        run('sca', trivy + ['fs', '--scanners', 'vuln', '--format', 'json', '/src/code'], json_report=True)
        run('image-scan', trivy + ['image', '--input', '/reports/image.tar', '--scanners', 'vuln',
                                  '--format', 'json'], json_report=True)
        run('sbom-sca', trivy + ['sbom', '--format', 'json', '/reports/image.cdx.json'], json_report=True)
        run('container-config', trivy + ['config', '--format', 'json', '/src/code'], json_report=True)
        # Only the temporary archive created above; never delete existing user files.
        archive.unlink()
    manifest['finished_utc'] = now()
    manifest['execution_ok'] = all(step['execution_ok'] for step in manifest['steps'])
    sast = json.loads((target / 'semgrep.json').read_text(encoding='utf-8')) if (target / 'semgrep.json').exists() else {}
    manifest['quality_gate_ok'] = manifest['execution_ok'] and bool(sast) and not sast.get('errors') and not any(
        hit['extra']['severity'] == 'ERROR' for hit in sast.get('results', [])) and all(
        step['exit_code'] == 0 for step in manifest['steps'] if step['name'].startswith('gitleaks-'))
    # CVE interpretation belongs in sca-sbom/sca-sbom.md; this is not release approval.
    save()
    return 0 if manifest['quality_gate_ok'] else 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True)
    parser.add_argument('--image', required=True)
    parser.add_argument('--destination', default='verification')
    parser.add_argument('--pull', action='store_true', help='Pull the pinned scanner images first')
    options = parser.parse_args()
    if options.pull:
        for reference in TOOLS.values():
            subprocess.run(['docker', 'pull', reference], check=True)
    sys.exit(collect(options.stage, options.image, options.destination))
