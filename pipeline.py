"""Cleaning -> correlation -> features -> detection -> evaluation -> incident report."""
from common import timeline, narrative
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix, average_precision_score
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
import matplotlib.pyplot as plt
import re
import json
import ipaddress
import joblib
import pandas as pd
import numpy as np
import matplotlib
matplotlib.use("Agg")

FEATURES = ["failed_before", "new_device", "external_ip", "off_hours", "no_mfa", "events",
            "sensitive_ratio", "downloads", "download_mb", "mins_to_download", "pages"]
NEEDED = {"authentication": "time user ip device result mfa session",
          "file access": "time user session file sensitivity action size_mb"}


def parse_time(s):
    out = pd.Series(pd.NaT, index=s.index, dtype="datetime64[ns]")
    for f in ["%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"]:
        out = out.fillna(pd.to_datetime(s, format=f, errors="coerce"))
    return out


def clean(df, name, quality):
    before = len(df)
    df["user"] = df["user"].astype(str).str.strip().str.lower()
    df["time"] = parse_time(df["time"])
    df = df.drop_duplicates().dropna(subset=["time", "user"])
    quality[name] = {"raw": before, "clean": len(df)}
    return df.sort_values("time")


def external(ip):
    try:
        return int(not ipaddress.ip_address(ip).is_private)
    except ValueError:
        return 0


def prepare(auth_src, app_text, file_src):
    quality = {}
    auth, files = pd.read_csv(auth_src), pd.read_csv(file_src)
    for name, df in [("authentication", auth), ("file access", files)]:
        missing = set(NEEDED[name].split()) - set(df.columns)
        if missing:
            raise ValueError(
                f"{name} log is missing columns: {', '.join(sorted(missing))}")
    auth = clean(auth, "auth", quality)
    auth["ip"] = auth.ip.fillna("unknown")
    auth["device"] = auth.device.fillna("unknown")
    files = clean(files, "file_access", quality)
    files.loc[files.size_mb < 0, "size_mb"] = np.nan
    files["size_mb"] = files.size_mb.fillna(files.groupby(
        "action").size_mb.transform("median")).fillna(0)
    pat = re.compile(r"^(.{19}) (\w+) user=(\S+) session=(\S+) GET (\S+)$")
    lines = app_text.splitlines()
    app = clean(pd.DataFrame([m.groups() for l in lines if (m := pat.match(l))],
                columns="time level user session page".split()), "application", quality)
    quality["application"]["raw"] = len(lines)

    ok = auth[auth.result == "SUCCESS"].drop_duplicates("session").copy()
    if ok.empty:
        raise ValueError("No successful logins found")
    fails = auth[auth.result == "FAIL"]
    ok["failed_before"] = [((fails.user == r.user) & fails.time.between(
        r.time - pd.Timedelta("10min"), r.time)).sum() for r in ok.itertuples()]
    # a device is "known" once the user has used it in 3 or more sessions
    ok["new_device"] = (ok.groupby(
        ["user", "device"]).session.transform("size") < 3).astype(int)
    ok["external_ip"] = ok.ip.map(external)
    ok["off_hours"] = (~ok.time.dt.hour.between(7, 20)).astype(int)
    ok["no_mfa"] = (ok.mfa != "YES").astype(int)

    f = files.merge(ok[["session", "time"]].rename(
        columns={"time": "login"}), on="session")
    f["dl"] = f.action.eq("DOWNLOAD")
    f["dl_mb"] = f.size_mb.where(f.dl, 0)
    f["sens"] = f.sensitivity.eq("HIGH")
    f["mins"] = (f.time - f.login).dt.total_seconds() / 60
    agg = f.groupby("session").agg(events=("file", "size"), sensitive=("sens", "sum"), downloads=("dl", "sum"),
                                   download_mb=("dl_mb", "sum"), duration_min=("mins", "max"))
    agg["mins_to_download"] = f[f.dl].groupby("session").mins.min()
    s = ok.merge(agg, on="session", how="left")
    s["mins_to_download"] = s.mins_to_download.fillna(999)
    s = s.fillna({c: 0 for c in agg.columns if c != "mins_to_download"})
    s["sensitive_ratio"] = s.sensitive / s.events.clip(lower=1)
    s["pages"] = s.session.map(app.groupby("session").size()).fillna(0)
    s["rule_score"] = (20*s.new_device + 15*s.external_ip + 10*s.off_hours + 10*s.no_mfa
                       + 10*(s.failed_before >= 2) + 15*(s.sensitive >= 2)
                       + 10*(s.download_mb > 20) + 10*(s.mins_to_download < 10))
    return s, auth, app, files, quality


def features(s):
    X = s[FEATURES].copy()
    X["download_mb"] = np.log1p(X.download_mb)
    return X


def main():
    s, auth, app, files, quality = prepare(
        "data/auth_log.csv", open("data/application.log").read(), "data/file_access_log.csv")
    s = s.merge(pd.read_csv("data/ground_truth.csv"), on="session")
    X = features(s)
    models = {
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=2000)),
        "Random Forest": RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced", random_state=42),
        "Gradient Boosting": HistGradientBoostingClassifier(learning_rate=0.05, max_iter=150, class_weight="balanced", random_state=42)}
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    probs = {n: cross_val_predict(m, X, s.label, cv=cv, method="predict_proba")[
        :, 1] for n, m in models.items()}
    preds = {"Rules (score >= 50)": (s.rule_score >= 50).values,
             **{n: p >= 0.5 for n, p in probs.items()}}
    results = []
    for name, p in preds.items():
        tn, fp, fn, tp = confusion_matrix(s.label, p).ravel()
        results.append(dict(model=name, precision=round(precision_score(s.label, p), 3), recall=round(recall_score(s.label, p), 3),
                            f1=round(f1_score(s.label, p), 3), PR_AUC=round(average_precision_score(s.label, probs.get(name, s.rule_score)), 3),
                            TP=int(tp), FP=int(fp), FN=int(fn), TN=int(tn)))
    results = pd.DataFrame(results)
    best = max(models, key=lambda n: tuple(
        results.set_index("model").loc[n, ["f1", "PR_AUC"]]))
    s["ml_score"] = s["risk"] = 100 * probs[best]
    s["flagged"] = (s.risk >= 50).astype(int)
    joblib.dump(models[best].fit(X, s.label), "output/model.joblib")

    rf = models["Random Forest"].fit(X, s.label)
    pd.Series(rf.feature_importances_, index=FEATURES).sort_values().plot.barh(
        figsize=(8, 4), color="#2563eb", title="Random Forest feature importance")
    plt.tight_layout()
    plt.savefig("output/feature_importance.png", dpi=150)
    plt.close()

    top = s.sort_values(
        ["risk", "rule_score", "download_mb"], ascending=False).iloc[0]
    for name, df in [("auth", auth), ("app", app), ("files", files)]:
        df.to_csv(f"output/clean_{name}.csv", index=False)
    s.to_csv("output/sessions_scored.csv", index=False)
    results.to_csv("output/model_results.csv", index=False)
    timeline(top, auth, app, files).to_csv(
        "output/incident_timeline.csv", index=False)
    open("output/incident_report.md", "w").write(narrative(top))
    json.dump(quality, open("output/data_quality.json", "w"), indent=2)
    print("Best:", best, "| sessions", len(s), "| attacks",
          int(s.label.sum()), "| alerts", int(s.flagged.sum()))
    print(quality)
    print(results.to_string(index=False))
    print(narrative(top))


if __name__ == "__main__":
    main()
