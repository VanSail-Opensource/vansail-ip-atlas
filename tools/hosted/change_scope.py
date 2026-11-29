"""Classify the complete Git diff. Unavailable or unfamiliar changes run all gates."""
import argparse
from fnmatch import fnmatchcase
import re
import subprocess

# Keep in sync with production-intake.yml's push.paths-ignore. These paths
# cannot change the compiler, VIA3 bytes, measured gates or release tooling.
FRONTEND_PATHS = (
    'web/**', 'configs/web.yaml', 'schemas/web.schema.json', 'docs/frontend.md',
    'tools/hosted/ui-regression.mjs', 'tools/hosted/browser-diagnostics-fixtures.mjs',
)


def frontend_only(paths):
    return bool(paths) and all(any(fnmatchcase(path, pattern) for pattern in FRONTEND_PATHS) for path in paths)


def classify(base, head, event):
    if event not in ('pull_request', 'push') or not all(
        re.fullmatch(r'[0-9a-f]{40}', value) and value != '0' * 40 for value in (base, head)
    ):
        return False
    revision = f'{base}...{head}' if event == 'pull_request' else f'{base}..{head}'
    try:
        output = subprocess.check_output(['git', 'diff', '--no-renames', '--name-only', '-z', revision, '--'], stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError:
        return False
    return frontend_only(output.decode('utf-8', 'surrogateescape').split('\0')[:-1])


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--base', required=True)
    parser.add_argument('--head', required=True)
    parser.add_argument('--event', required=True)
    args = parser.parse_args()
    print('data=' + ('false' if classify(args.base, args.head, args.event) else 'true'))
