A. The README.md

    Overview: "Solutions for the Cloud Monitoring Student position home assignment."

    How to Run: One command for each task (e.g., python task1/detector.py).

    Assumptions: Explaination of choices made (e.g., "For Task 1, I used a keyword-based approach rather than ML because...").
```
Upwind
├─ README.md
├─ requirements.txt
├─ task1_phishing
│  ├─ config.py
│  ├─ main.py
│  ├─ phishing_detector.py
│  ├─ sample_email.txt
│  └─ tests
│     ├─ samples
│     │  ├─ bad_email_1.txt
│     │  ├─ bad_email_2.txt
│     │  ├─ bad_email_3.txt
│     │  ├─ bad_email_4.txt
│     │  ├─ good_email_1.txt
│     │  ├─ good_email_2.txt
│     │  ├─ good_email_3.txt
│     │  └─ good_email_4.txt
│     └─ test_detector.py
├─ task2_sandbox
│  └─ sandbox_manager.py
├─ task3_sqli
│  └─ auth_manager.py
└─ ui
   ├─ app.py
   ├─ static
   │  └─ style.css
   └─ templates
      ├─ base.html
      ├─ index.html
      └─ phishing.html

```
task3_sqli/
  __init__.py            # exports AuthManager + public types
  config.py              # DB path, seed users, flags
  database.py            # connect/init/seed
  models.py              # User, AuthResult dataclasses
  auth_manager.py        # thin wrapper around chosen backend
  vulnerable_backend.py  # unsafe string-built SQL
  secure_backend.py      # parameterized query / prepared statement
  audit.py               # structured logging helpers (event dicts)
  tests/
    test_sqli.py

# TODO
Refactor task1,2 modules to be SINGLETONS
```
Upwind
├─ README.md
├─ requirements.txt
├─ task1_phishing
│  ├─ main.py
│  ├─ phishing_config.py
│  ├─ phishing_detector.py
│  └─ tests
│     ├─ data
│     │  ├─ evaluate_detector.py
│     │  └─ nazario_enron_merged.csv
│     ├─ samples
│     │  ├─ bad_email_1.txt
│     │  ├─ bad_email_2.txt
│     │  ├─ bad_email_3.txt
│     │  ├─ bad_email_4.txt
│     │  ├─ good_email_1.txt
│     │  ├─ good_email_2.txt
│     │  ├─ good_email_3.txt
│     │  └─ good_email_4.txt
│     └─ test_detector.py
├─ task2_sandbox
│  ├─ docker_driver.py
│  ├─ main.py
│  ├─ monitor.py
│  ├─ sandbox_config.py
│  ├─ sandbox_service.py
│  └─ tests
│     ├─ samples
│     │  ├─ bad_cryptominer.py
│     │  ├─ bad_sim.py
│     │  ├─ good_logger.py
│     │  └─ good_network_tool.py
│     └─ test_sandbox.py
├─ task3_sqli
│  ├─ auth_manager.py
│  ├─ database.py
│  ├─ main.py
│  ├─ models.py
│  ├─ secure_backend.py
│  ├─ sqli_config.py
│  ├─ tests
│  │  └─ test_sqli.py
│  └─ vulnerable_backend.py
└─ ui
   ├─ app.py
   ├─ static
   │  └─ style.css
   └─ templates
      ├─ base.html
      ├─ index.html
      ├─ phishing.html
      ├─ sandbox.html
      └─ sqli.html

```
```
Upwind
├─ README.md
├─ requirements.txt
├─ task1_phishing
│  ├─ data
│  │  └─ nazario_enron_merged.csv
│  ├─ main.py
│  ├─ phishing_config.py
│  ├─ phishing_detector.py
│  └─ tests
│     ├─ evalaute_unittests.py
│     ├─ evaluate_dataset.py
│     └─ samples
│        ├─ bad_email_1.txt
│        ├─ bad_email_2.txt
│        ├─ bad_email_3.txt
│        ├─ bad_email_4.txt
│        ├─ good_email_1.txt
│        ├─ good_email_2.txt
│        ├─ good_email_3.txt
│        └─ good_email_4.txt
├─ task2_sandbox
│  ├─ docker_driver.py
│  ├─ main.py
│  ├─ monitor.py
│  ├─ sandbox_config.py
│  ├─ sandbox_service.py
│  └─ tests
│     ├─ samples
│     │  ├─ bad_cryptominer.py
│     │  ├─ bad_sim.py
│     │  ├─ good_logger.py
│     │  └─ good_network_tool.py
│     └─ test_sandbox.py
├─ task3_sqli
│  ├─ auth_manager.py
│  ├─ database.py
│  ├─ main.py
│  ├─ models.py
│  ├─ secure_backend.py
│  ├─ sqli_config.py
│  ├─ tests
│  │  └─ test_sqli.py
│  └─ vulnerable_backend.py
└─ ui
   ├─ app.py
   ├─ static
   │  └─ style.css
   └─ templates
      ├─ base.html
      ├─ index.html
      ├─ phishing.html
      ├─ sandbox.html
      └─ sqli.html

```
```
Upwind
├─ gmail_addon
│  ├─ appscript.json
│  ├─ Code.gs
│  └─ README.md
├─ README.md
├─ requirements.txt
├─ task1_phishing
│  ├─ data
│  │  └─ nazario_enron_merged.csv
│  ├─ main.py
│  ├─ phishing_config.py
│  ├─ phishing_detector.py
│  └─ tests
│     ├─ evalaute_unittests.py
│     ├─ evaluate_dataset.py
│     └─ samples
│        ├─ bad_email_1.txt
│        ├─ bad_email_2.txt
│        ├─ bad_email_3.txt
│        ├─ bad_email_4.txt
│        ├─ good_email_1.txt
│        ├─ good_email_2.txt
│        ├─ good_email_3.txt
│        └─ good_email_4.txt
├─ task2_sandbox
│  ├─ docker_driver.py
│  ├─ main.py
│  ├─ monitor.py
│  ├─ sandbox_config.py
│  ├─ sandbox_service.py
│  └─ tests
│     ├─ samples
│     │  ├─ bad_cryptominer.py
│     │  ├─ bad_sim.py
│     │  ├─ good_logger.py
│     │  └─ good_network_tool.py
│     └─ test_sandbox.py
├─ task3_sqli
│  ├─ auth_manager.py
│  ├─ database.py
│  ├─ main.py
│  ├─ models.py
│  ├─ secure_backend.py
│  ├─ sqli_config.py
│  ├─ tests
│  │  └─ test_sqli.py
│  └─ vulnerable_backend.py
└─ ui
   ├─ app.py
   ├─ static
   │  └─ style.css
   └─ templates
      ├─ base.html
      ├─ index.html
      ├─ phishing.html
      ├─ sandbox.html
      └─ sqli.html

```