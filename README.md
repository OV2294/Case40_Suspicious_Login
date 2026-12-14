# Case Study 40: Suspicious Login Followed by Data Access

A Python-based security analytics project that investigates potentially suspicious user sessions by combining authentication logs, application logs, and file-access logs. It cleans noisy log data, engineers session-level features, compares rule-based detection with machine-learning models, assigns a risk score to each session, and presents the results in an interactive Streamlit dashboard.

> **Important:** The included logs are synthetic demonstration data. A high risk score is an investigation signal, not proof of malicious activity or the identity of the person behind a session. Review alerts with the appropriate security team before taking action.

## Project overview

The project focuses on a common security scenario: a login that may be followed by unusual access to application pages or sensitive files.

It uses three log sources:

- **Authentication log** — login time, user, IP address, device, success/failure result, MFA status, and session ID.
- **Application log** — timestamped application requests, including the user, session, and requested page.
- **File-access log** — file views/downloads, sensitivity level, file size, and session ID.

The pipeline links these sources and evaluates signals such as:

- Repeated failed logins before a successful login
- A device that is not frequently associated with the user
- An external IP address
- Login outside the configured working-hours window
- Missing MFA
- Access to sensitive files
- Large or rapid downloads

The dashboard allows an analyst to filter sessions, review alerts, inspect event timelines, examine supporting and conflicting evidence, and download an incident report.

## Main features

- Synthetic noisy log generation for repeatable demonstrations
- Data cleaning, timestamp normalization, duplicate removal, and missing/invalid-value handling
- Parsing of application log lines with a regular expression
- Joining authentication, application, and file-access activity by user/session and time
- Session-level feature engineering and a rule-based risk score
- Comparison of Logistic Regression, Random Forest, and HistGradientBoosting models using stratified cross-validation
- Evaluation with precision, recall, F1-score, PR-AUC, and confusion-matrix counts
- Saved model and session-level risk predictions
- Interactive Streamlit dashboard with filters, charts, event timeline, evidence, recommendations, and report download
- Optional Power BI dashboard file for additional reporting

## Technology stack

- Python
- pandas and NumPy
- scikit-learn
- joblib
- Matplotlib
- Plotly
- Streamlit
- Power BI (optional dashboard file)

## Repository structure

```text
Case40_Suspicious_Login/
│
├── .streamlit/
│   └── config.toml
│
├── data/
│   ├── application.log
│   ├── auth_log.csv
│   ├── file_access_log.csv
│   └── ground_truth.csv
│
├── output/
│   ├── clean_app.csv
│   ├── clean_auth.csv
│   ├── clean_files.csv
│   ├── data_quality.json
│   ├── feature_importance.png
│   ├── incident_report.md
│   ├── incident_timeline.csv
│   ├── model.joblib
│   ├── model_comparison.png
│   ├── model_results.csv
│   ├── risk_distribution.png
│   ├── sessions_scored.csv
│   └── screens/
│
├── common.py
├── dashboard.py
├── generate_data.py
├── pipeline.py
├── requirements.txt
├── README.md
├── Supicious_Login_PowerBi_Dashboard.pbix
└── Supicious_Login_PowerBi_Dashboard.png
```

The ZIP also contains the case-study reference documents (PDF, DOCX, and PPTX). They are supporting material rather than runtime dependencies. The `.agents/` folder is an editor/agent-specific local configuration and is not required to run the project.

### Python files

| File               | Purpose                                                                                                                                                                                                                 |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `generate_data.py` | Creates the synthetic authentication, application, file-access, and ground-truth datasets in `data/`. It deliberately introduces noisy timestamps, duplicate rows, missing values, and malformed application-log lines. |
| `pipeline.py`      | Implements log parsing and cleaning, joins the three sources, engineers session-level features, calculates rule scores, trains/evaluates candidate models, selects a model, and writes results to `output/`.            |
| `common.py`        | Contains shared functions for building an event timeline, collecting supporting/conflicting evidence, generating response recommendations, and writing an incident narrative.                                           |
| `dashboard.py`     | Runs the Streamlit application. It loads the generated outputs or accepts uploaded logs, scores sessions, and displays the investigation dashboard.                                                                     |

### Data files

| File                       | Description                                                                                                                                         |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `data/auth_log.csv`        | Authentication events, including successful and failed login attempts.                                                                              |
| `data/application.log`     | Raw text application events.                                                                                                                        |
| `data/file_access_log.csv` | File view/download events and file sensitivity/size information.                                                                                    |
| `data/ground_truth.csv`    | Synthetic session labels used for supervised model evaluation (`1` = attack/stealth/insider in the generator; `0` = other generated session types). |

### Generated output files

| File                            | Description                                                                           |
| ------------------------------- | ------------------------------------------------------------------------------------- |
| `output/clean_auth.csv`         | Cleaned authentication data.                                                          |
| `output/clean_app.csv`          | Parsed and cleaned application events.                                                |
| `output/clean_files.csv`        | Cleaned file-access data.                                                             |
| `output/sessions_scored.csv`    | Session-level features, labels, rule scores, model risk scores, and alert flags.      |
| `output/model.joblib`           | The selected fitted scikit-learn model, used by the dashboard to score uploaded logs. |
| `output/model_results.csv`      | Model-comparison metrics.                                                             |
| `output/data_quality.json`      | Raw and cleaned row counts for the log sources.                                       |
| `output/incident_timeline.csv`  | Timeline for the highest-ranked session selected by the pipeline.                     |
| `output/incident_report.md`     | Generated narrative report for that session.                                          |
| `output/feature_importance.png` | Random Forest feature-importance chart.                                               |
| `output/screens/`               | Dashboard screenshots, if included.                                                   |

Some output files are generated when you run the pipeline. The repository may also include previously generated example outputs.

## Setup and installation

### 1. Clone the repository

```powershell
git clone https://github.com/ov2294/Case40_Suspicious_Login.git
cd Case40_Suspicious_Login
```

### 2. Create a virtual environment (recommended)

Windows PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\activate
```

If PowerShell blocks activation, you can use the environment's Python executable directly:

```powershell
.venv\Scripts\python.exe -m pip install --upgrade pip
```

### 3. Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Use Python 3.10 or newer. A recent Python version supported by the listed packages is recommended.

## Run the project

Run these commands from the project root folder, in this order.

### Step 1 — Generate the sample logs

```powershell
python generate_data.py
```

This creates or replaces the four sample data files in `data/`.

### Step 2 — Run the analysis and train the model

```powershell
python pipeline.py
```

The pipeline cleans and joins the logs, creates session-level features, compares the candidate models, saves the selected model, and writes reports/charts/CSV outputs into `output/`.

### Step 3 — Launch the Streamlit dashboard

```powershell
streamlit run dashboard.py
```

Streamlit will print a local URL in the terminal (normally `http://localhost:8501`). Open that URL in your browser.

**Run the generator and pipeline before launching the dashboard.** The dashboard expects the generated files and trained model in `output/`.

## Using your own log files

In the dashboard sidebar, choose **Upload my own logs** and provide all three files:

1. Authentication log (`.csv`)
2. Application log (`.log` or `.txt`)
3. File-access log (`.csv`)

The uploaded CSV files must contain the following columns.

**Authentication CSV**

```text
time,user,ip,device,result,mfa,session
```

**File-access CSV**

```text
time,user,session,file,sensitivity,action,size_mb
```

The application log must contain lines in this format:

```text
2026-11-24 23:47:00 INFO user=user22 session=S00383 GET /records/customer
```

The parser accepts timestamps in these formats:

- `YYYY-MM-DD HH:MM:SS`
- `DD/MM/YYYY HH:MM:SS`
- `YYYY/MM/DD HH:MM:SS`

The uploaded data is scored using the model trained on the included sample dataset. Uploaded data does not include ground-truth labels for evaluation, so treat its scores as indicative and validate findings independently.

## Model and scoring notes

The pipeline compares:

- Logistic Regression (with feature scaling)
- Random Forest
- HistGradientBoosting

It uses stratified 5-fold cross-validation and compares precision, recall, F1-score, and PR-AUC. The selected model is fitted on the available labelled sample sessions and saved as `output/model.joblib`.

The dashboard's alert threshold is adjustable. The risk score represents the model-estimated probability for the positive class, scaled to 0–100. The separate rule score is a hand-built indicator score; it is not the same as the model probability.

## Power BI dashboard

The repository includes `Supicious_Login_PowerBi_Dashboard.pbix` and a PNG preview. Open the `.pbix` file in Microsoft Power BI Desktop to explore the report. The Power BI file is optional and is not needed to run the Python/Streamlit application.

## Limitations and responsible use

- The supplied dataset is synthetic and contains deliberately injected patterns; results may not represent real-world security traffic.
- The supervised model depends on the quality and representativeness of labelled incidents.
- Real attacks may be rare, subtle, or different from the generated scenarios.
- Logs alone cannot establish intent or identify who was physically using an account.
- A new device, external IP, unusual hour, or bulk download may have a legitimate explanation.
- Do not upload confidential production logs or personal data to a public GitHub repository. Sanitize data and obtain authorization before using real logs.
- This project is a learning/demo tool, not a replacement for a production SIEM, endpoint monitoring, or incident-response process.

## Troubleshooting

- **`FileNotFoundError` for files in `data/`:** Run `python generate_data.py` from the project root.
- **`FileNotFoundError` for files in `output/`:** Run `python pipeline.py` before starting the dashboard.
- **Missing Python package:** Activate the virtual environment and run `pip install -r requirements.txt`.
- **Dashboard upload error:** Check that the CSV column names match the required schemas and that application log lines match the documented format.

## Learning outcomes

This project demonstrates practical use of log analysis, data cleaning, regular-expression parsing, feature engineering, supervised classification, model evaluation, data visualization, and an interactive dashboard for security-event investigation.
