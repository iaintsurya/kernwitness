"""One structured call to any OpenAI-compatible model, with a disk cache, pacing and a trace log."""

import hashlib
import json
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

import openai

DEFAULT_URL = "https://api.groq.com/openai/v1"
DEFAULT_MODEL = "openai/gpt-oss-120b"
MAX_WAIT = 90  # a longer wait means the daily quota is gone


class QuotaExhausted(Exception):
    pass


class NoModel(Exception):
    pass


def check_url(url):
    """The API key and prompts must not cross a network unencrypted."""
    parts = urlsplit(url)
    if parts.scheme != "https" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise NoModel(f"LLM_BASE_URL must start with https:// (got {parts.scheme or 'no scheme'})")
    return url


class LLM:
    def __init__(self, cache_dir, offline=False, log=None):
        self.cache_dir = Path(cache_dir)
        self.model = os.environ.get("LLM_MODEL", DEFAULT_MODEL)
        self.key = os.environ.get("LLM_API_KEY") or os.environ.get("GROQ_API_KEY")
        self.offline = offline or not self.key
        self.log = log
        self.client = None if self.offline else openai.OpenAI(
            api_key=self.key, base_url=check_url(os.environ.get("LLM_BASE_URL", DEFAULT_URL)), max_retries=0, timeout=120)

    def ask(self, role, system, user, schema):
        """Return a validated `schema` instance."""
        request = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {"type": "json_schema", "json_schema": {
                "name": schema.__name__, "strict": True, "schema": schema.model_json_schema()}},
            "temperature": 0,
            "max_completion_tokens": 2500,
        }
        if "gpt-oss" in self.model:
            request["reasoning_effort"] = "low"
        key = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()[:32]
        path = self.cache_dir / f"{key}.json"
        if path.exists():
            saved = json.loads(path.read_text())
            self._record(role, key, saved, cached=True)
            return schema.model_validate_json(saved["content"])
        if self.offline:
            raise NoModel(f"no saved answer for {role} and no API key set")
        saved = self._call(request)
        answer = schema.model_validate_json(saved["content"])  # never cache an answer that does not fit
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(saved, indent=1))
        self._record(role, key, saved, cached=False)
        return answer

    def _call(self, request):
        for _ in range(6):
            start = time.time()
            try:
                response = self.client.chat.completions.create(**request)
            except openai.RateLimitError as error:
                wait = float(error.response.headers.get("retry-after", 20))
                if wait > MAX_WAIT:
                    raise QuotaExhausted(f"daily quota used up; try again in {wait / 60:.0f} min") from error
                time.sleep(wait + 1)
                continue
            except (openai.AuthenticationError, openai.PermissionDeniedError) as error:
                raise NoModel("the model provider rejected the API key") from error
            return {
                "content": response.choices[0].message.content or "",
                "model": request["model"],
                "input_tokens": response.usage.prompt_tokens,
                "output_tokens": response.usage.completion_tokens,
                "seconds": round(time.time() - start, 2),
            }
        raise QuotaExhausted("still rate limited after 6 tries")

    def _record(self, role, key, saved, cached):
        if self.log:
            self.log.parent.mkdir(parents=True, exist_ok=True)
            entry = {k: v for k, v in saved.items() if k != "content"}
            with self.log.open("a") as f:
                f.write(json.dumps({"role": role, "request": key, "cached": cached, **entry}) + "\n")
