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
    line = "=" * 62
    print(line + "\n STEP 1: DATA CLEANING\n" + line)
    print(f"{'Log source':<16}{'Raw rows':>10}{'Clean rows':>12}{'Removed':>9}")
    for name, q in quality.items():
        print(
            f"{name:<16}{q['raw']:>10,}{q['clean']:>12,}{q['raw'] - q['clean']:>9,}")
    s = s.merge(pd.read_csv("data/ground_truth.csv"), on="session")
    X = features(s)
    print("\n" + line + "\n STEP 2: CORRELATION AND FEATURE ENGINEERING\n" + line)
    print(f"Sessions built from the three logs : {len(s):,}")
    print(f"Features per session               : {len(FEATURES)}")
    print("Features:")
    print("  login   :", ", ".join(FEATURES[:5]))
    print("  activity:", ", ".join(FEATURES[5:]))
    print(
        f"Malicious sessions                 : {int(s.label.sum())} ({100 * s.label.mean():.1f}%)")
    print("\n" + line + "\n STEP 3: DETECTION MODELS (5-fold cross-validation)\n" + line)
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
    imp = pd.Series(rf.feature_importances_, index=FEATURES).sort_values()
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.barh(imp.index, imp.values, color=[
            "#f59e0b" if f in FEATURES[:5] else "#2563eb" for f in imp.index])
    ax.set_title("Random Forest feature importance")
    ax.legend(handles=[plt.Rectangle((0, 0), 1, 1, color="#f59e0b"), plt.Rectangle((0, 0), 1, 1, color="#2563eb")],
              labels=["Login feature", "Activity feature"], loc="lower right")
    plt.tight_layout()
    plt.savefig("output/feature_importance.png", dpi=150)
    plt.close()

    fig, ax = plt.subplots(figsize=(9, 4.5))
    metrics, cols, w = ["precision", "recall", "f1", "PR_AUC"], [
        "#2563eb", "#f59e0b", "#10b981", "#8b5cf6"], 0.2
    for i, (m, c) in enumerate(zip(metrics, cols)):
        bars = ax.bar(np.arange(len(results)) + (i - 1.5) * w,
                      results[m], w, label=m.replace("_", "-"), color=c)
        ax.bar_label(bars, fmt="%.2f", fontsize=7)
    ax.set_xticks(range(len(results)))
    ax.set_xticklabels(results.model, fontsize=9)
    ax.set_ylim(0, 1.15)
    ax.set_title("Model comparison")
    ax.legend(ncol=4, loc="upper left")
    plt.tight_layout()
    plt.savefig("output/model_comparison.png", dpi=150)
    plt.close()

    fig, ax = plt.subplots(figsize=(9, 4.5))
    ax.hist([s[s.label == 0].risk, s[s.label == 1].risk], bins=25, stacked=True,
            color=["#60a5fa", "#dc2626"], label=["Benign sessions", "Malicious sessions"])
    ax.set_yscale("log")
    ax.axvline(50, ls="--", color="#10b981",
               lw=2, label="Alert threshold (50)")
    ax.set_xlabel("Risk score")
    ax.set_ylabel("Sessions (log scale)")
    ax.set_title("Risk score distribution")
    ax.legend()
    plt.tight_layout()
    plt.savefig("output/risk_distribution.png", dpi=150)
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
    print(f"{'Model':<22}{'Precision':>10}{'Recall':>8}{'F1':>7}{'PR-AUC':>8}{'FP':>5}{'FN':>5}")
    for r in results.itertuples():
        print(f"{r.model:<22}{r.precision:>10.3f}{r.recall:>8.3f}{r.f1:>7.3f}{r.PR_AUC:>8.3f}{r.FP:>5}{r.FN:>5}")
    r = results.set_index("model").loc[best]
    print(f"\nBest model (highest F1): {best}")
    print(
        f"  It finds {int(r.TP)} of {int(r.TP + r.FN)} attacks and raises {int(r.FP)} false alarms.")
    print("\n" + line + "\n STEP 4: ALERTS\n" + line)
    print(f"Sessions analysed: {len(s):,} | Alerts (risk >= 50): {int(s.flagged.sum())}"
          f" | Users with alerts: {s[s.flagged == 1].user.nunique()}")
    print("\nTop 10 highest-risk sessions:")
    print(f"{'session':<9}{'user':<8}{'time':<18}{'device':<10}{'sens':>5}{'MB':>8}{'risk':>6}")
    for x in s.sort_values(["risk", "rule_score", "download_mb"], ascending=False).head(10).itertuples():
        print(f"{x.session:<9}{x.user:<8}{x.time:%d-%b %H:%M}   {x.device:<10}"
              f"{int(x.sensitive):>5}{x.download_mb:>8.1f}{x.risk:>6.0f}")
    print("\n" + line + "\n STEP 5: INCIDENT TIMELINE - " +
          f"{top.user} / {top.session}" + "\n" + line)
    for e in timeline(top, auth, app, files).head(12).itertuples():
        print(f"{e.time:%H:%M:%S}  {e.source:<15}{e.detail}")
    print("...\n")
    print(narrative(top))
    print(line + "\nOutputs saved to output/: sessions_scored.csv, model_results.csv,")
    print("incident_timeline.csv, incident_report.md, model.joblib and 3 charts (.png)")
    print("Next: streamlit run dashboard.py")


if __name__ == "__main__":
    main()
