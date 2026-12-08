# Cross-SDK auth resolution cases

`cases.json` describes how an SDK must choose its authentication mode from a
`pty auth login` credentials file and the environment. The Python SDK and the
Java SDK both run every case, so they make the same choice, or report the same
error, for the same setup.

The same cases are run by the
[Java SDK](https://github.com/Protegrity-AI-Developer-Edition/protegrity-ai-developer-java)
from `application-protector-java/src/test/resources/cross_sdk/cases.json`.
Each SDK runs its tests on its own. Neither suite needs the other repository or
language installed.

All values in the file are fake. Hosts use the reserved `example.test` domain,
except `protect_host`, which uses the SDK's default API host because the SDK
only accepts allowed hosts there. No case contacts a real service: the token
endpoint is replaced by a fake in both test suites.

## Running the cases

Python (from the repository root):

```bash
pytest tests/unit/sso/test_cross_sdk_fixtures.py
pytest tests/unit/sso/test_cross_sdk_fixtures.py -k partial_trio_email_only   # one case
```

Java (from the Java repository root):

```bash
./mvnw -pl application-protector-java test -Dtest=CrossSdkFixturesTest
./mvnw -pl application-protector-java test -Dtest=CrossSdkFixturesTest -DcrossSdk.case=partial_trio_email_only
```

## Changing a case

Both SDKs are expected to give the same result for every case. If they disagree
on a case, fix the SDK that is wrong. Do not weaken the expected result to make
both pass.

## Format

```jsonc
{
  "format_version": 1,
  "base_credentials": { ... },        // a valid credentials.json
  "default_token_response": { "status": 200, "body": { ... } },
  "cases": [
    {
      "id": "unique_snake_case_id",
      "description": "What the case checks.",
      "env": { "NAME": "value" },     // the only variables set; everything else is unset
      "credentials": { ... },         // optional; omitted means no credentials file
      "credentials_file_mode": "0644",// optional; default "0600"
      "config_file": "key: value\n",  // optional config.yaml contents
      "token_response": { ... },      // optional; overrides default_token_response
      "posix_only": true,             // optional; skipped on Windows
      "expect": { "mode": "sso", "protect_host": "https://..." }
      // or:     { "error": ["fragment", "another fragment"] }
    }
  ]
}
```

`credentials` takes one of:

- `{}`: write `base_credentials` unchanged;
- `{"set": {...}, "remove": [...]}`: start from `base_credentials`, then set or
  remove fields;
- `{"raw": "..."}`: write this text exactly (for corrupt files).

`expect` has exactly one of:

- `mode`, and optionally `protect_host`: the resolved auth mode and API host;
- `error`: text fragments that must all appear in the error message.

For `sso`, the runner also initialises the SSO provider, so host binding and
token refresh are checked. For other modes only the selection is compared,
because their providers would contact a real service.

Bump `format_version` only for changes that older runners cannot read, and
update both runners at the same time.
