# 🧪 End-to-End Test Suite for Protegrity Developer Python using Pytest-BDD

This repository contains end-to-end (E2E) tests written using **pytest** with BDD-style scenarios. All tests are located in the `e2e/` directory.

---

## 🛠️ Prerequisites

Ensure that you have signed-up for Protegrity AI Developer Edition and following are installed on your system (Linux/Windows/MacOS):

-   **Python**: Version 3.11 or higher
-   **Docker Compose**
-   **Allure**

---

## ⚙️ Setup Instructions

1. Copy `docker-compose.yml` from the `data-discovery` folder of the `protegrity-ai-developer-edition` repo to the root of this repo `protegrity-ai-developer-python`.

2. Create a `samples` folder in the root of this repo for the sample-app scenarios, using files from the `protegrity-ai-developer-edition` repo:

    - Copy the `shared` folder to the root of this repo.
    - Copy the five `sample-app-*.py` files (from `solutions/find-and-redact/`, `solutions/find-and-protect/` and `data-protection/samples/python/`) into `samples/python/`.
    - Create shortcuts (symbolic links) `samples/config.json` → `shared/config.json` and `samples/sample-data` → `shared/data`. They must be shortcuts, not copies, so the apps see the config changes the tests make.

    Without `samples`, only the sample-app scenarios fail.

3. Navigate to the root directory and install the required dependencies:

```bash
pip install -r requirements.txt
```

4. Run the `docker-compose.yml` file located in the root directory:

```bash
docker compose up -d
```

> **Note:** Automation assumes that Docker Compose is running on `localhost`.  
> If it needs to run on a different machine, add the `"endpoint_url"` key in the `shared/config.json` and `tests/e2e/data/mapping_config.json` files with a valid Discover URL.
> Example: `"endpoint_url": "http://<IP>:8580/pty/data-discovery/v1.1/classify"`

5. Sign in with `pty auth login`, or configure the environment variables with the credentials received during Protegrity AI Developer Edition registration: DEV_EDITION_EMAIL, DEV_EDITION_PASSWORD and DEV_EDITION_API_KEY. Set these environment variables using your preferred method, such as `.env` files, `export` commands, system environment settings, or shell configuration files. If these variables are set, they are used instead of the `pty auth login` sign-in.

> **Configuration:** The sample apps read `shared/config.json` (keys such as `method`, `masking_char`, `named_entity_map` and `endpoint_url`, described in the [Configuration section](https://github.com/Protegrity-AI-Developer-Edition/protegrity-ai-developer-edition#-configuration) of the Developer Edition README). The tests read `tests/e2e/data/mapping_config.json`. SDK settings such as the API host and auth mode come from environment variables or `~/.protegrity/config.yaml`; see the Configuration section of the [main README](../../README.md).

6. Generate the `environment.properties` file to capture environment details for the Allure report:

```bash
python tests/e2e/utils/generate_env_details.py
```

---

## 🚀 Running the Tests

From the root directory, run the tests using:

```bash
pytest tests/e2e --disable-warnings
```

-   Results are stored in the `allure-results/` directory

---

## 📊 Generating the Allure Report

After running the tests, generate the Allure report with:

```bash
allure generate allure-results -o allure-report --clean
```

-   `--clean`: Clears previous report data before generating a new one

---

## 🌐 Viewing the Allure Report

To open the generated report in your browser:

```bash
allure open allure-report
```
