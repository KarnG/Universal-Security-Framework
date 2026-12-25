"""AWS questions, `service Operation {"Parameter": "value"}`, signed by botocore. Only Get, List and Describe."""

from __future__ import annotations

import json
import re

from ..manifest import Question
from ..util import UsvafError
from . import SignInFailed, Way, answer

LINE = re.compile(r"([a-z0-9-]+) ((?:Get|List|Describe)[A-Za-z0-9]+)(?: (\{.*\}))?")
NEVER = re.compile(r"Secret|Password|Token|Decrypt|GetObject$|GetParameter|Credential(?!Report)", re.I)


class Aws:
    def __init__(self, way: Way):
        try:
            import botocore.config
            import botocore.session
        except ImportError:
            raise UsvafError("no_library", "AWS needs botocore: run the installer with --aws") from None
        if (way.credential or {}).get("kind") != "aws":
            raise SignInFailed("wrong_kind", "AWS needs a credential of the kind aws")
        self.way, self._clients = way, {}
        self._session = botocore.session.Session()
        self._config = botocore.config.Config(connect_timeout=min(way.seconds, 10), read_timeout=way.seconds, retries={"max_attempts": 2}, proxies={}, ignore_configured_endpoint_urls=True)

    def _client(self, service: str):  # noqa: ANN202 - botocore makes these classes while it runs
        if service not in self._clients:
            credential = self.way.credential
            self._clients[service] = self._session.create_client(
                service, region_name=self.way.options.get("region", "us-east-1"), config=self._config, aws_access_key_id=credential["access_key"], aws_secret_access_key=credential["secret_key"],
                aws_session_token=credential.get("session_token"))
        return self._clients[service]

    def ask(self, question: Question, line: str) -> dict:
        from botocore.exceptions import BotoCoreError, ClientError

        parts = LINE.fullmatch(line)
        if not parts or NEVER.search(parts[2]):
            return answer("failed", why="this is no question to AWS that only reads")
        client = self._client(parts[1])
        method = next((name for name, operation in client.meta.method_to_api_mapping.items() if operation == parts[2]), "")
        if not method:
            return answer("absent", why=f"{parts[1]} has no {parts[2]}")
        try:
            reply = getattr(client, method)(**json.loads(parts[3] or "{}"))
        except ClientError as error:
            code = str(error.response.get("Error", {}).get("Code", ""))
            status = int(error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0))
            if re.search("InvalidClientTokenId|SignatureDoesNotMatch|ExpiredToken|InvalidAccessKeyId|UnrecognizedClient", code):
                raise SignInFailed("sign_in_refused", f"AWS did not accept the credential ({code})") from None
            if re.search("Denied|Unauthorized", code):
                return answer("refused", code=status, why=f"the account may not read this ({code})")
            return answer("absent" if re.match("NoSuch", code) or "NotFound" in code else "failed", code=status, why=f"AWS answered {code}")
        except BotoCoreError as error:
            return answer("failed", why=f"no answer from AWS ({type(error).__name__})")
        reply.pop("ResponseMetadata", None)
        return answer("ok", json.dumps(reply, default=str), code=200)

    def close(self) -> None:
        for client in self._clients.values():
            client.close()
