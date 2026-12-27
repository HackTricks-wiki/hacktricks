"""Exercise the workflow's actual wget flags against transient HTTP failures."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import threading
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/translate_all.yml'
PAYLOAD = b'# shared translation script\n'


def download_commands():
    commands = []
    for line in WORKFLOW.read_text().splitlines():
        if line.strip().startswith('wget '):
            args = shlex.split(line.strip())
            commands.append(args[:args.index('-O')])
    return commands


@contextmanager
def endpoint(statuses):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status = statuses[min(len(requests), len(statuses) - 1)]
            requests.append(status)
            body = PAYLOAD if status == 200 else b'temporarily unavailable\n'
            self.send_response(status)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f'http://127.0.0.1:{server.server_port}/translator.py', requests
        finally:
            server.shutdown()
            thread.join(timeout=5)


@unittest.skipUnless(shutil.which('wget'), 'requires the workflow GNU wget client')
class TranslationHTTPRetryTests(unittest.TestCase):
    def run_download(self, statuses):
        commands = download_commands()
        self.assertTrue(commands, 'workflow downloads must remain covered')
        self.assertTrue(all(command == commands[0] for command in commands))
        with tempfile.TemporaryDirectory() as folder, endpoint(statuses) as (url, requests):
            output = Path(folder) / 'translator.py'
            result = subprocess.run(commands[0] + ['-O', str(output), url],
                                    capture_output=True, timeout=30)
            return result.returncode, output.read_bytes(), list(requests)

    def test_transient_503_retries_and_downloads_complete_script(self):
        code, data, requests = self.run_download([503, 200])
        self.assertEqual(code, 0)
        self.assertEqual(data, PAYLOAD)
        self.assertEqual(requests, [503, 200])

    def test_persistent_503_stops_after_the_configured_five_attempts(self):
        code, _data, requests = self.run_download([503])
        self.assertNotEqual(code, 0)
        self.assertEqual(requests, [503] * 5)

    def test_missing_script_404_fails_without_retrying(self):
        code, _data, requests = self.run_download([404])
        self.assertNotEqual(code, 0)
        self.assertEqual(requests, [404])


if __name__ == '__main__':
    unittest.main()
