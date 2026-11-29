from pathlib import Path
import unittest
from unittest.mock import patch

import yaml

from tools.hosted.change_scope import FRONTEND_PATHS, classify, frontend_only


class ChangeScopeTests(unittest.TestCase):
    def test_frontend_only_skips_database_jobs(self):
        self.assertTrue(frontend_only(['web/app/pages/ip/index.vue', 'web/app/workers/atlas.ts', 'configs/web.yaml']))
        self.assertFalse(frontend_only([]))
        for path in ('go.mod', 'internal/via3/reader.go', 'configs/sources.yaml', '.github/workflows/production-intake.yml', 'tools/hosted/production-build.py'):
            self.assertFalse(frontend_only(['web/nuxt.config.ts', path]))

    def test_full_diff_and_default_to_full_checks(self):
        base, head = 'a' * 40, 'b' * 40
        with patch('tools.hosted.change_scope.subprocess.check_output', return_value=b'web/app/app.vue\0') as git:
            self.assertTrue(classify(base, head, 'pull_request'))
            self.assertIn(base + '...' + head, git.call_args.args[0])
            self.assertTrue(classify(base, head, 'push'))
            self.assertIn(base + '..' + head, git.call_args.args[0])
            self.assertFalse(classify(base, head, 'workflow_dispatch'))
            self.assertFalse(classify('0' * 40, head, 'push'))

    def test_scheduled_and_manual_intake_remain_eligible(self):
        doc = yaml.load(Path('.github/workflows/production-intake.yml').read_text(), Loader=yaml.BaseLoader)['on']
        self.assertEqual(tuple(doc['push']['paths-ignore']), FRONTEND_PATHS)
        self.assertIn('workflow_dispatch', doc)
        self.assertIn('schedule', doc)
