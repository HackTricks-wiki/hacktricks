import json
from pathlib import Path
import subprocess
import sys
import unittest

from translation_matrix import LANGUAGES, REVIEWED_EDITION_LIMIT, reviewed_chapter_paths


class ReviewedEditionMatrixTests(unittest.TestCase):
    def matrix(self, *args):
        script = Path(__file__).with_name('translation_matrix.py')
        output = subprocess.check_output([sys.executable, str(script), *args], text=True)
        return json.loads(output.removeprefix('matrix='))['include']

    def test_exact_editions_are_deduplicated_and_kept_with_their_language(self):
        jobs = self.matrix('--reviewed-editions', json.dumps({
            'pt': ['src/second.md', 'src/second.md', 'src/a guide.md'],
            'fr': ['src/first.md'],
        }))
        self.assertEqual(jobs, [
            {'name': 'French', 'language': 'French', 'branch': 'fr', 'files': 'src/first.md'},
            {'name': 'Portuguese', 'language': 'Brazilian Portuguese', 'branch': 'pt',
             'files': 'src/a guide.md,src/second.md'},
        ])

    def test_legacy_matrix_has_no_per_language_file_override(self):
        self.assertEqual([job['branch'] for job in self.matrix()], [code for _, code in LANGUAGES])
        self.assertEqual(self.matrix('--only', 'fr, de'), [
            {'name': 'German', 'language': 'German', 'branch': 'de'},
            {'name': 'French', 'language': 'French', 'branch': 'fr'},
        ])

    def test_invalid_mappings_are_rejected(self):
        for value in (
            '{}', '[]', 'not json', '{"fr": [], "fr": ["src/first.md"]}',
            '{"en": ["src/first.md"]}', '{"fr": []}', '{"fr": "src/first.md"}',
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                reviewed_chapter_paths(value)
        for path in (None, '', 'src/SUMMARY.md', 'src/../other.md', 'src//x.md', 'scripts/tool.md',
                     'src/a,b.md', 'src/a\nb.md', 'src/a.txt', 'src/first.md '):
            with self.subTest(path=path), self.assertRaises(ValueError):
                reviewed_chapter_paths(json.dumps({'fr': [path]}))

    def test_batch_limit_counts_language_and_chapter_pairs(self):
        paths = [f'src/chapter-{index}.md' for index in range(REVIEWED_EDITION_LIMIT)]
        self.assertEqual(len(reviewed_chapter_paths(json.dumps({'de': paths}))['de']), REVIEWED_EDITION_LIMIT)
        with self.assertRaisesRegex(ValueError, 'at most'):
            reviewed_chapter_paths(json.dumps({'de': paths, 'fr': paths[:1]}))


    def test_explicit_30_edition_limit(self):
        paths = [f'src/chapter-{index}.md' for index in range(30)]
        jobs = self.matrix('--reviewed-editions', json.dumps({'de': paths}), '--reviewed-batch-size', '30')
        self.assertEqual(len(jobs[0]['files'].split(',')), 30)
        with self.assertRaisesRegex(ValueError, 'at most 30'):
            reviewed_chapter_paths(json.dumps({'de': paths, 'fr': paths[:1]}), batch_size=30)
