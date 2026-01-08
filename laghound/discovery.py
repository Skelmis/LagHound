import time
from datetime import timedelta
from pathlib import Path

import httpx
import idox
import orjson
from idox.idox import InjectionPoint


def run_discovery(
    request_file: Path,
    real_users: list[str],
    fake_users: list[str],
    time_between_requests: timedelta = timedelta(seconds=5),
    total_requests_per_user: int = 2,
    string_to_replace_with_users: str = "$USER",
    time_between_responses_for_tbue: timedelta = timedelta(milliseconds=35),
    protocol: str = "https",
):
    file_data = request_file.read_text()
    base_request: idox.Request = idox.Idox.split_request(file_data)

    injection_string: str = string_to_replace_with_users
    if string_to_replace_with_users in base_request.url:
        injection_string: InjectionPoint = InjectionPoint.URL
    elif string_to_replace_with_users in str(base_request.headers):
        injection_string: InjectionPoint = InjectionPoint.HEADERS
    elif string_to_replace_with_users in str(base_request.cookies):
        injection_string: InjectionPoint = InjectionPoint.COOKIES
    elif string_to_replace_with_users in str(base_request.body):
        injection_string: InjectionPoint = InjectionPoint.BODY
    else:
        raise ValueError(
            f"Failed to find {string_to_replace_with_users} in the request"
        )

    if "Content-Length" in base_request.headers:
        base_request.headers.pop("Content-Length")

    real_user_times: list[float] = []
    fake_user_times: list[float] = []

    with httpx.Client(verify=False) as client:
        for append_to, data in (
            (real_user_times, real_users),
            (fake_user_times, fake_users),
        ):
            for user in data:
                for _ in range(total_requests_per_user):
                    url = base_request.url
                    if injection_string is InjectionPoint.URL:
                        url = base_request.url.replace(
                            string_to_replace_with_users, user
                        )

                    # Guesstimate this is correct
                    if not url.startswith("http"):
                        url = f"{protocol}://" + url

                    if base_request.body:
                        if isinstance(base_request.body, dict):
                            body: dict = base_request.body
                            if injection_string is InjectionPoint.BODY:
                                body: bytes = orjson.dumps(body)
                                bod: bytes = body.replace(
                                    string_to_replace_with_users, user
                                )
                                body: dict = orjson.loads(body)

                            resp = client.request(
                                base_request.method,
                                url=url,
                                cookies=base_request.cookies,
                                json=body,
                                headers=base_request.headers,
                            )
                        else:
                            body = base_request.body
                            if injection_string is InjectionPoint.BODY:
                                body = body.replace(string_to_replace_with_users, user)

                            resp = client.request(
                                base_request.method,
                                url=url,
                                cookies=base_request.cookies,
                                content=body,
                                headers=base_request.headers,
                            )
                    else:
                        resp = client.request(
                            base_request.method,
                            url=url,
                            cookies=base_request.cookies,
                            headers=base_request.headers,
                        )

                    append_to.append(resp.elapsed.total_seconds())
                    time.sleep(time_between_requests.total_seconds())

    avg_real = sum(real_user_times) / len(real_user_times)
    avg_fake = sum(fake_user_times) / len(fake_user_times)
    likely_enumeration = False
    if avg_real > time_between_responses_for_tbue.total_seconds() > avg_fake:
        likely_enumeration = True
    print("Real users avg:", sum(real_user_times) / len(real_user_times))
    print("False users avg:", sum(fake_user_times) / len(fake_user_times))
    print("Enumeration likely:", likely_enumeration)
    print("Based on the numbers you should make your own call though.")
