"""Scoped BrowserSkill probe of the existing authenticated browser profile."""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from evi_adapters.cartridge_auth import AuthError


def fetch_script(desc: Mapping[str, Any]) -> str:
    # Fixed non-production selector: exercises the authenticated search route,
    # unlike /api/status, which may be public. Never accept user-supplied JS or queries.
    request = {'params': {'index': desc['probe_index'], 'body': {
        'size': 0, '_source': False, 'query': {'match_none': {}}}}}
    config = {'origin': desc["base_url"], 'request': json.dumps(request, separators=(',', ':')), 'maxBytes': 2_000_000}
    return """(async () => {
      const c = CONFIG;
      if (location.origin !== c.origin) return {failure: 'origin'};
      let response;
      try {
        response = await fetch(c.origin + '/internal/search/es', {
          method: 'POST', credentials: 'same-origin', redirect: 'manual',
          headers: {'kbn-xsrf': 'true', 'Content-Type': 'application/json',
                    'elastic-api-version': '1', 'x-elastic-internal-origin': 'Kibana'},
          body: c.request, signal: AbortSignal.timeout(20000)
        });
        if (response.type === 'opaqueredirect' || response.status === 401 || response.status === 403)
          return {failure: 'login'};
        if (response.status !== 200) return {failure: 'http'};
        if (!response.headers.get('content-type')?.includes('json')) return {failure: 'login'};
        // Auth-only example: never send documents or the HTTP body to the host.
        const reader = response.body.getReader(); const decoder = new TextDecoder();
        const text = []; let size = 0;
        for (;;) {
          const {done, value} = await reader.read(); if (done) break;
          size += value.byteLength;
          if (size > c.maxBytes) { await reader.cancel(); return {failure: 'size'}; }
          text.push(decoder.decode(value, {stream: true}));
        }
        text.push(decoder.decode());
        const data = JSON.parse(text.join(''));
        if (data.isRunning || data.isPartial) return {failure: 'partial'};
        const raw = data.rawResponse ?? data;
        if (raw.error || raw.timed_out || raw._shards?.failed || !Array.isArray(raw.hits?.hits))
          return {failure: 'search'};
        return {data: true};
      } catch (_) { return {failure: 'data'}; }
    })()""".replace('CONFIG', json.dumps(config, separators=(',', ':')))


class Browser:
    def __init__(self, desc: Mapping[str, Any], credentials: Mapping[str, str]) -> None:
        self.desc = desc
        executable, home = Path(credentials['bsk']), Path(credentials['home'])
        if (not executable.is_absolute() or not home.is_absolute() or not executable.is_file()
                or not home.is_dir() or not os.access(executable, os.X_OK)):
            raise AuthError('Kibana setup requires absolute paths to an executable bsk CLI and its daemon user home.')
        self.executable = str(executable)
        self.env = {'HOME': str(home), 'PATH': '/usr/local/bin:/usr/bin:/bin', 'BSK_AUTO_START': '0'}
        self.sid: str | None = None
        self.scope = 'evi-kibana-' + secrets.token_hex(8)

    def reconcile(self) -> None:
        if self.sid:
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                subprocess.run([self.executable, 'cooperate', 'sync', '--session', self.sid,
                                '--scope', self.scope, '--json'], capture_output=True,
                               env=self.env, timeout=10, check=False)

    def command(self, *args: str, timeout: int = 30) -> str:
        try:
            process = subprocess.run([self.executable, *args], capture_output=True, text=True,
                                     env=self.env, timeout=timeout, check=False)
        except subprocess.TimeoutExpired:
            # Reconcile once, never repeat the timed-out browser action.
            if args[0] != 'cooperate':
                self.reconcile()
            raise AuthError('Kibana browser command timed out. Reconcile the browser task before retrying.') from None
        except OSError:
            raise AuthError('Kibana browser is unavailable. Check the configured bsk CLI and daemon.') from None
        if any('dialog_pending' in text or re.search(r'"effect_state"\s*:\s*"unknown"', text)
               for text in (process.stdout, process.stderr)):
            if args[0] != 'cooperate':
                self.reconcile()
            raise AuthError('Kibana browser task is suspended. Resolve its dialog or unknown action before retrying.')
        if process.returncode:
            raise AuthError('Kibana browser command failed. Check the existing daemon, extension and SSO login.')
        return process.stdout

    def probe(self) -> bool:
        try:
            started = json.loads(self.command('session', 'start', '--scope', self.scope, '--json',
                                             '--agent-name', 'EVI Kibana', '--name', 'evi-kibana', '--no-focus'))
            if not isinstance(started, dict):
                raise AuthError('Kibana browser returned invalid session data.')
            sid = started['session_id']
            if not isinstance(sid, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}', sid):
                raise AuthError('Kibana browser returned invalid session data.')
            self.sid = sid
            self.command('navigate', self.desc["base_url"] + '/api/status', '--session', self.sid,
                         '--scope', self.scope,
                         '--timeout', '20s', '--json')
            sync = json.loads(self.command('cooperate', 'sync', '--settle', '--session', self.sid,
                                           '--scope', self.scope, '--json'))
            if not isinstance(sync, dict):
                raise AuthError('Kibana browser requires a fresh observation.')
            context, observation = sync['context_id'], sync['observation_id']
            if not all(isinstance(v, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}', v)
                       for v in (context, observation)):
                raise AuthError('Kibana browser requires a fresh observation.')
            evaluated = json.loads(self.command('evaluate', '--session', self.sid, '--scope', self.scope,
                                                '--context', context, '--observation', observation,
                                                '--json', '--timeout', '25s', fetch_script(self.desc)))
            if not isinstance(evaluated, dict) or evaluated.get('ok') is not True:
                raise AuthError('Kibana browser evaluation failed. Check SSO and retry with a fresh observation.')
            value = evaluated['value']
            if not isinstance(value, dict):
                raise AuthError('Kibana browser returned invalid search data.')
            failure = value.get('failure')
            messages = {
                'origin': 'Kibana SSO login is required at the configured Kibana origin.',
                'login': 'Kibana SSO login or read access is required in the connected browser.',
                'size': 'Kibana response was too large. Use a narrower time window.',
                'partial': 'Kibana search was incomplete. Use a narrower time window.',
                'http': 'Kibana returned an unsuccessful HTTP status.',
                'search': 'Kibana search failed. Use a narrower time window or check access.',
                'data': 'Kibana returned invalid search data or the request timed out.',
            }
            if failure:
                raise AuthError(messages.get(failure, "Invalid browser probe") if isinstance(failure, str)
                                else "Invalid browser probe", expired=failure in ("origin", "login"))
            if value.get('data') is not True:
                raise AuthError('Invalid Kibana probe response.')
            return True
        except (KeyError, ValueError, TypeError) as exc:
            if isinstance(exc, AuthError):
                raise
            raise AuthError("Invalid BrowserSkill response") from None
        finally:
            if self.sid:
                with contextlib.suppress(AuthError):
                    self.command('--scope', self.scope, 'session', 'stop', self.sid, timeout=10)
                self.sid = None


def probe(desc: Mapping[str, Any], references: Mapping[str, str]) -> None:
    Browser(desc, references).probe()
