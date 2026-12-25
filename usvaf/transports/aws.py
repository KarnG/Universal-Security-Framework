"""AWS questions, `service@region Operation {"Parameter": "value"}`, signed by botocore. Only Get, List and Describe.

Without `@region` the question goes to the region of the target: IAM and S3 give one answer for the whole account."""

from __future__ import annotations

import json
import re

from ..manifest import Question
from ..util import UsvafError
from . import NotReached, SignInFailed, Way, answer

LINE = re.compile(r"([a-z0-9-]+)(?:@([a-z0-9-]+))? ((?:Get|List|Describe)[A-Za-z0-9]+)(?: (\{.*\}))?")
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
        self.way, self._clients, self._silent, self._reached = way, {}, set(), False
        self._session = botocore.session.Session()
        self._config = botocore.config.Config(connect_timeout=min(way.seconds, 10), read_timeout=way.seconds, retries={"mode": "standard", "max_attempts": 4}, proxies={}, ignore_configured_endpoint_urls=True)

    def _client(self, service: str, region: str):  # noqa: ANN202 - botocore makes these classes while it runs
        if (service, region) not in self._clients:
            credential = self.way.credential
            self._clients[service, region] = self._session.create_client(
                service, region_name=region, endpoint_url=self.way.options.get("_practice"), config=self._config, aws_access_key_id=credential["access_key"], aws_secret_access_key=credential["secret_key"],
                aws_session_token=credential.get("session_token"))
        return self._clients[service, region]

    def ask(self, question: Question, line: str) -> dict:
        from botocore.exceptions import ClientError, ConnectionError, EndpointConnectionError

        parts = LINE.fullmatch(line)
        if not parts or NEVER.search(parts[3]):
            return answer("failed", why="this is no question to AWS that only reads")
        region = parts[2] or self.way.options.get("region", "us-east-1")
        if (parts[1], region) in self._silent:
            return answer("failed", why=f"{parts[1]} in {region} did not answer")      # not again: each try takes long
        client = self._client(parts[1], region)
        method = next((name for name, operation in client.meta.method_to_api_mapping.items() if operation == parts[3]), "")
        if not method:
            return answer("absent", why=f"{parts[1]} has no {parts[3]}")
        try:
            reply = getattr(client, method)(**json.loads(parts[4] or "{}"))
        except ClientError as error:
            self._reached = True
            code = str(error.response.get("Error", {}).get("Code", ""))
            status = int(error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0))
            if re.search("InvalidClientTokenId|SignatureDoesNotMatch|ExpiredToken|InvalidAccessKeyId|UnrecognizedClient", code):
                raise SignInFailed("sign_in_refused", f"AWS did not accept the credential ({code})") from None
            if re.search("Denied|Unauthorized", code):
                return answer("refused", code=status, why=f"the account may not read this ({code})")
            return answer("absent" if re.match("NoSuch", code) or "NotFound" in code else "failed", code=status, why=f"AWS answered {code}")
        except ConnectionError as error:
            # Two signs together: the maker's list does not name this service there, and there is nobody to ask.
            if isinstance(error, EndpointConnectionError) and parts[2] and region not in self._session.get_available_regions(parts[1], self._session.get_partition_for_region(region)):
                return answer("absent", why=f"{parts[1]} is not offered in {region}")
            if not self._reached:
                raise NotReached("not_reached", f"AWS cannot be reached from here ({type(error).__name__})") from None
            self._silent.add((parts[1], region))
            return answer("failed", why=f"no answer from AWS ({type(error).__name__})")
        except Exception as error:  # noqa: BLE001 - botocore also lets errors of its parser through, and one odd answer must not end the run
            return answer("failed", why=f"no answer from AWS ({type(error).__name__})")
        self._reached = True
        reply.pop("ResponseMetadata", None)
        return answer("ok", json.dumps(reply, default=str), code=200)

    def close(self) -> None:
        for client in self._clients.values():
            client.close()
