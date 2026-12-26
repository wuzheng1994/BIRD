import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from replay_verify import config
from replay_verify.arbitration import main


class ArbitrationCliTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.event = self.root / 'data' / 'events' / '20151204_1930'
        self.event.mkdir(parents=True)
        self.args = ['--project-root', str(self.root), '--event-name', self.event.name, '--dry-run', '--json']
        self.live = self.event / 'verification_report.json'
        self.live.write_text('previous result', encoding='utf-8')

    def dry_run(self, expected_status):
        buf = io.StringIO()
        with redirect_stdout(buf), patch.object(config, 'CACHE_DIR', self.root / 'cache'):
            self.assertEqual(main(self.args), expected_status)
        self.assertEqual(self.live.read_text(encoding='utf-8'), 'previous result')
        report = json.loads((self.event / 'verification_report.dryrun.json').read_text(encoding='utf-8'))
        self.assertEqual(json.loads(buf.getvalue()), report)
        return report

    def test_bundled_candidates_without_simulation(self):
        for name in ('root_cause_report.json', 'score.json'):
            shutil.copyfile(config.BUNDLE_EVENTS / self.event.name / name, self.event / name)
        with patch('replay_verify.arbiter.run_hypothesis') as simulate:
            report = self.dry_run(0)
            simulate.assert_not_called()
        self.assertTrue(report['supported'])
        self.assertTrue(report['candidates'])

    def test_unsupported_event_preserves_previous_verdict(self):
        with patch.object(config, 'SCRIPTS_DIR', self.root / 'empty'), patch.object(config, 'GENERATED_DIR', self.root / 'empty'):
            report = self.dry_run(2)
        self.assertFalse(report['supported'])
        self.assertEqual(report['verdict'], 'abstain')
